#!/usr/bin/env python3
"""Failover exercise: a resilient installation is broken on purpose while it works.

Three control-plane replicas, three workers and a load balancer run in containers
(compose.yaml). A client keeps requesting changes to a real PostgreSQL. Meanwhile each scenario
cuts a network, kills a process or freezes one. At the end the rules that must always hold are
checked:

  * never two scheduler leaders at once, and a new one within the time limit
  * no change is applied twice, and none that the target has is reported as not done, or the reverse
  * a request that the client repeats (same idempotency key) makes one change
  * every change and every job comes to an end; nothing stays stuck
  * the audit chain is unbroken

Needs Docker, iptables and root (or sudo) for the network cuts. Standard library only.

  test/ha/run.py                         every scenario
  test/ha/run.py leader-cut worker-kill  some of them
  SKIP_BUILD=1 test/ha/run.py            use the images aetherion/aetherd:dev and aeth-worker:dev as they are

Containers on one machine share its kernel, clock and disk. This shows how Aetherion reacts to lost
connections and processes, not how three real machines behave.
"""
import datetime
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PROJECT = os.environ.get("HA_PROJECT", "aeth-ha")
PORT = os.environ.setdefault("HA_PORT", "18090")
URL = f"http://127.0.0.1:{PORT}"
for k, n in (("HA_PASSWORD", 16), ("HA_MASTER_KEY", 32), ("HA_WORKER_TOKEN", 24)):
    os.environ.setdefault(k, secrets.token_hex(n))
PASSWORD = os.environ["HA_PASSWORD"]
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", os.path.join(HERE, "compose.yaml")]
REPLICAS, WORKERS = ["aetherd-a", "aetherd-b", "aetherd-c"], ["worker-a", "worker-b", "worker-c"]
SUDO = [] if os.geteuid() == 0 else ["sudo"]
DONE = {"succeeded", "failed", "verification_failed", "inconclusive", "policy_denied", "cancelled", "rejected", "partially_applied"}
FAILOVER_LIMIT = float(os.environ.get("HA_FAILOVER_LIMIT", "45"))  # seconds without a leader
APPLY_SECONDS = 6  # how long the target takes for a change, so that faults hit changes halfway

problems, notes = [], []
began = time.time()


def say(*a):
    print(f"[{time.time() - began:6.1f}s]", *a, flush=True)


def problem(text):
    problems.append(text)
    say("FAIL", text)


def sh(*args, check=True, quiet=True):
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(args)}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def box(service):
    return f"{PROJECT}-{service}-1"


def psql(sql, service="postgres", user="aether", db="aetherion"):
    return sh("docker", "exec", box(service), "psql", "-U", user, "-d", db, "-XAtqc", sql).strip()


def call(method, path, body=None, token=None, headers=None, timeout=15):
    req = urllib.request.Request(URL + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json", **({"authorization": "Bearer " + token} if token else {}), **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out, kind = r.read(), r.headers.get("content-type", "")
    return json.loads(out) if out and kind.startswith("application/json") else out or None


def insist(method, path, body=None, token=None, headers=None, within=120):
    """What a client has to do in an outage: ask again. Returns the answer and how often it failed."""
    end, failed = time.time() + within, 0
    while True:
        try:
            return call(method, path, body, token, headers), failed
        except (urllib.error.HTTPError, OSError, ValueError) as e:
            if isinstance(e, urllib.error.HTTPError) and e.code < 500 and e.code not in (408, 429):
                raise RuntimeError(f"{method} {path}: {e.code} {e.read()[:300]!r}")
            failed += 1
            if time.time() > end:
                raise RuntimeError(f"{method} {path} did not work for {within} s: {e}")
            time.sleep(0.5)


# ---- faults ----

def cut(service):
    """Packets vanish in both directions, as with a dead switch. No connection is closed: each side
    has to notice the silence by itself."""
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", box(service)).strip()
    for chain in ("INPUT", "OUTPUT"):
        sh(*SUDO, "nsenter", "-t", pid, "-n", "iptables", "-I", chain, "!", ("-i" if chain == "INPUT" else "-o"), "lo", "-j", "DROP")


def heal(service):
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", box(service)).strip()
    for chain in ("INPUT", "OUTPUT"):
        sh(*SUDO, "nsenter", "-t", pid, "-n", "iptables", "-F", chain)


died = []  # (service, time): a killed process writes no last line
thawed = []  # (service, time): a frozen process does nothing, whatever it believes


def kill(service):
    died.append((service, time.time()))
    sh("docker", "kill", "-s", "KILL", box(service))


def start(service):
    sh("docker", "start", box(service))


# ---- what the logs say about leadership ----

def stamp(s):
    s = re.sub(r"(\.\d{6})\d*", r"\1", s).replace("Z", "+00:00")
    return datetime.datetime.fromisoformat(s).timestamp()


def terms():
    """Every period of scheduler leadership: [start, end or None, replica]."""
    out = []
    for r in REPLICAS:
        events = [(t, "died") for s, t in died if s == r]
        for line in sh("docker", "logs", "-t", box(r)).splitlines() + subprocess.run(["docker", "logs", "-t", box(r)], capture_output=True, text=True).stderr.splitlines():
            at, _, rest = line.partition(" ")
            if "scheduler leadership acquired" in rest:
                events.append((stamp(at), "acquired"))
            elif "scheduler leadership lost" in rest or '"shutting down"' in rest:
                events.append((stamp(at), "lost"))
        cur = None
        for t, what in sorted(events):
            if what == "acquired":
                cur = [t, None, r]
                out.append(cur)
            elif cur:
                cur[1], cur = t, None
    return sorted(out, key=lambda x: x[0])


def leader(within=FAILOVER_LIMIT, other_than=None, since=None):
    """Waits for a leader (that is not other_than) and returns it with the seconds it took."""
    since = since or time.time()
    while True:
        now = [t for t in terms() if t[1] is None and t[2] != other_than]
        if now:
            return now[-1][2], max(0.0, now[-1][0] - since)
        if time.time() - since > within:
            problem(f"no new leader within {within:.0f} s (the old one was {other_than})")
            return None, within
        time.sleep(1)


# ---- the client ----

class Client(threading.Thread):
    """Requests one change after another, repeating a request until it is answered."""

    def __init__(self, token, conn):
        super().__init__(daemon=True)
        self.token, self.conn = token, conn
        self.stop, self.made, self.failed, self.longest = threading.Event(), {}, 0, 0.0

    def run(self):
        n = 0
        while not self.stop.is_set():
            n += 1
            name, t = f"ha_{n:04d}", time.time()
            try:
                c, failed = insist("POST", "/api/v1/orgs/acme/changes", {"connection_id": self.conn, "operation": "postgres.create_schema", "environment": "development",
                                   "title": name, "params": {"database": "postgres", "schema": name}}, self.token, {"Idempotency-Key": name})
            except RuntimeError as e:
                problem(f"a change could not be requested: {e}")
                return
            self.made[name], self.failed = c["id"], self.failed + failed
            self.longest = max(self.longest, time.time() - t)
            self.stop.wait(1.5)


def applying():
    """Workers that hold a change.apply job now."""
    return psql("SELECT DISTINCT lease_owner FROM jobs WHERE kind='change.apply' AND status='leased'").split()


def busy_worker(within=60):
    end = time.time() + within
    while time.time() < end:
        w = [x for x in applying() if x in WORKERS]
        if w:
            return w[0]
        time.sleep(0.3)
    raise RuntimeError("no worker is applying a change")


# ---- scenarios ----

def leader_cut():
    old, _ = leader()
    say("cut the network of the leader", old)
    t = time.time()
    cut(old)
    new, took = leader(other_than=old, since=t)
    say(f"{new} leads after {took:.1f} s")
    notes.append(f"leader's network cut: new leader after {took:.0f} s")
    time.sleep(5)
    heal(old)
    time.sleep(10)


def leader_kill():
    old, _ = leader()
    say("kill the leader", old)
    t = time.time()
    kill(old)
    new, took = leader(other_than=old, since=t)
    say(f"{new} leads after {took:.1f} s")
    notes.append(f"leader killed: new leader after {took:.0f} s")
    start(old)
    time.sleep(5)


def leader_freeze():
    """A process that hangs keeps its connections open: its machine still answers for it."""
    old, _ = leader()
    say("freeze the leader", old)
    t = time.time()
    sh("docker", "pause", box(old))
    try:
        new, took = leader(other_than=old, since=t, within=60)
        say(f"{new} leads after {took:.1f} s")
        notes.append(f"leader frozen: new leader after {took:.0f} s")
    finally:
        sh("docker", "unpause", box(old))
        thawed.append((old, time.time()))
    time.sleep(10)


def worker_kill():
    w = busy_worker()
    say("kill", w, "while it applies a change")
    kill(w)
    time.sleep(8)
    start(w)


def worker_cut():
    w = busy_worker()
    say("cut the network of", w, "while it applies a change, for longer than its lease")
    cut(w)
    time.sleep(85)
    heal(w)


def worker_freeze():
    w = busy_worker()
    say("freeze", w, "while it applies a change, for longer than its lease")
    sh("docker", "pause", box(w))
    time.sleep(85)
    sh("docker", "unpause", box(w))


def database_kill():
    say("kill the platform's database, and start it after 10 s")
    t = time.time()
    sh("docker", "kill", "-s", "KILL", box("postgres"))
    time.sleep(10)
    start("postgres")
    while sh("docker", "inspect", "-f", "{{.State.Health.Status}}", box("postgres")).strip() != "healthy":
        time.sleep(0.5)
    back = time.time()
    insist("GET", "/readyz")
    say(f"ready {time.time() - back:.1f} s after the database")
    notes.append(f"database killed for {back - t:.0f} s: ready {time.time() - back:.0f} s after it was back")
    leader()


def rolling_restart():
    for r in REPLICAS:
        say("restart", r, "as an update would")
        sh("docker", "restart", "-t", "25", box(r))
        # A rollout goes on when the new one is ready.
        end = time.time() + 60
        while time.time() < end and not ready(r):
            time.sleep(0.5)
        time.sleep(2)
    leader()


def ready(r):
    ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", box(r)).strip()
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://{ip}:8080/readyz", timeout=2) as a:
            return a.status == 200
    except OSError:
        return False


SCENARIOS = {"leader-cut": leader_cut, "leader-kill": leader_kill, "leader-freeze": leader_freeze, "worker-kill": worker_kill,
             "worker-cut": worker_cut, "worker-freeze": worker_freeze, "database-kill": database_kill, "rolling-restart": rolling_restart}


# ---- the rules ----

def check_rules(client):
    say("no more faults; waiting for the work to end")
    made, end = client.made, time.time() + 300
    while time.time() < end:
        open_jobs = psql("SELECT count(*) FROM jobs WHERE status IN ('queued','leased') AND kind LIKE 'change.%'")
        if open_jobs == "0":
            break
        time.sleep(2)
    else:
        problem("jobs still open 5 minutes after the last fault:\n" + psql("SELECT kind,status,attempt,max_attempts,lease_owner,lease_expires_at-now(),next_run_at-now(),left(error,100) FROM jobs WHERE status IN ('queued','leased') AND kind LIKE 'change.%'"))

    rows = [json.loads(x) for x in psql("SELECT json_build_object('id',id,'title',title,'status',status) FROM change_requests").splitlines()]
    by_title = {}
    for r in rows:
        by_title.setdefault(r["title"], []).append(r)
    log = subprocess.run(["docker", "logs", box("target")], capture_output=True, text=True)
    ran = re.findall(r'CREATE SCHEMA (?:IF NOT EXISTS )?"?(ha_\d+)"?', "\n".join(x for x in (log.stdout + log.stderr).splitlines() if "statement:" in x or "execute" in x))
    there = set(psql("SELECT nspname FROM pg_namespace WHERE nspname LIKE 'ha\\_%'", "target", "postgres", "postgres").split())
    outcome = {}
    for name, cid in made.items():
        cs = by_title.get(name, [])
        if len(cs) != 1 or cs[0]["id"] != cid:
            problem(f"{name}: requested once (repeated with one idempotency key), but there are {len(cs)} changes")
            continue
        status = cs[0]["status"]
        outcome[status] = outcome.get(status, 0) + 1
        if status not in DONE:
            problem(f"{name}: still {status}")
        if ran.count(name) > 1:
            problem(f"{name}: applied {ran.count(name)} times")
        if status == "succeeded" and name not in there:
            problem(f"{name}: reported as succeeded, but the target does not have it")
        if status in ("failed", "verification_failed") and name in there:
            problem(f"{name}: reported as {status}, but the target has it")
    say(f"{len(made)} changes: {outcome}; {len(ran)} applied; {client.failed} requests repeated, the longest wait was {client.longest:.1f} s")
    notes.append(f"{len(made)} changes requested, {len(ran)} applied, none twice" if len(set(ran)) == len(ran) else "changes were applied twice")
    notes.append(f"outcomes {outcome}; the client repeated {client.failed} requests and waited {client.longest:.0f} s at most")
    lost = outcome.get("failed", 0) + outcome.get("inconclusive", 0)
    if outcome.get("succeeded", 0) < len(made) * 0.7:
        problem(f"only {outcome.get('succeeded', 0)} of {len(made)} changes succeeded")
    elif lost:
        notes.append(f"{lost} changes were interrupted and say so")

    ts = terms()
    for a, b in zip(ts, ts[1:]):
        # A frozen leader cannot know that it was replaced; it must notice as soon as it runs again.
        allowed = max([b[0] + 0.05] + [t + 1 for s, t in thawed if s == a[2] and t > b[0]])
        if a[1] is None or a[1] > allowed:
            over = "still" if a[1] is None else f"for {a[1] - b[0]:.2f} s more"
            problem(f"two leaders: {b[2]} started while {a[2]} led {over}")
    say("leaders:", " -> ".join(t[2] for t in ts))
    v, _ = insist("GET", "/api/v1/orgs/acme/audit/verify", token=client.token)
    if not (v.get("valid") or v.get("ok")):
        problem(f"the audit chain is broken: {v}")
    left = psql("SELECT count(*) FROM outbox WHERE delivered_at IS NULL AND occurred_at < now() - interval '1 minute'")
    if left != "0":
        problem(f"{left} events were never delivered")
    check_logs()


def check_logs():
    for r in REPLICAS + WORKERS:
        log = subprocess.run(["docker", "logs", box(r)], capture_output=True, text=True)
        if re.search(r'^panic:|\bDATA RACE\b|"msg":"panic"|fatal error:', log.stdout + log.stderr, re.M):
            problem(f"{r} crashed:\n" + "\n".join(x for x in (log.stdout + log.stderr).splitlines() if "panic" in x or "fatal error" in x)[:1500])


def up(slow=True):
    """Starts the installation with a connection to the target. Returns a session and the connection."""
    if not os.environ.get("SKIP_BUILD"):
        for t in ("aetherd", "aeth-worker"):
            say("build", t)
            extra = ["--secret", "id=extra_ca,src=" + os.environ["EXTRA_CA"]] if os.environ.get("EXTRA_CA") else []
            sh("docker", "build", "-q", *extra, "--target", t, "-t", f"aetherion/{t}:dev", ROOT)
    sh(*COMPOSE, "up", "-d", "--wait", "--wait-timeout", "180")
    insist("GET", "/readyz")
    token = insist("POST", "/api/v1/auth/login", {"email": "admin@aetherion.local", "password": PASSWORD})[0]["token"]
    if slow:
        psql(f"CREATE FUNCTION slow() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep({APPLY_SECONDS}); END'; "
             "CREATE EVENT TRIGGER slow ON ddl_command_start WHEN TAG IN ('CREATE SCHEMA') EXECUTE FUNCTION slow()", "target", "postgres", "postgres")
    ref = insist("POST", "/api/v1/orgs/acme/secrets", {"name": "target", "value": PASSWORD}, token)[0]["ref"]
    conn = insist("POST", "/api/v1/orgs/acme/connections", {"name": "target", "provider": "postgresql", "discover": True, "secret_ref": ref,
                  "config": {"host": "target", "user": "postgres", "database": "postgres", "sslmode": "disable"}}, token)[0]["connection"]["id"]
    return token, conn


def down():
    keep = os.environ.get("HA_LOGS")
    if keep:
        os.makedirs(keep, exist_ok=True)
        for s in REPLICAS + WORKERS + ["postgres", "target", "lb"]:
            with open(os.path.join(keep, s + ".log"), "w") as f:
                subprocess.run(["docker", "logs", "-t", box(s)], stdout=f, stderr=subprocess.STDOUT)
    if not os.environ.get("HA_KEEP"):
        for s in REPLICAS + WORKERS:
            subprocess.run(["docker", "unpause", box(s)], capture_output=True)
        subprocess.run([*COMPOSE, "down", "-v", "--remove-orphans", "-t", "2"], capture_output=True)


def main():
    wanted = sys.argv[1:] or list(SCENARIOS)
    for w in wanted:
        if w not in SCENARIOS:
            sys.exit(f"no scenario {w}; there are {', '.join(SCENARIOS)}")
    try:
        token, conn = up()
        who, _ = leader()
        say("running;", who, "leads")
        client = Client(token, conn)
        client.start()
        time.sleep(6)
        for w in wanted:
            say("----", w)
            SCENARIOS[w]()
        time.sleep(3)
        client.stop.set()
        client.join(150)
        check_rules(client)
    except Exception as e:  # noqa: BLE001 - the stack is always removed, and the reason shown
        problem(f"{type(e).__name__}: {e}")
    finally:
        down()
    finish(["## Failover exercise", "", f"Scenarios: {', '.join(wanted)}. Containers on one machine, which only approximates separate machines.", ""] + [f"- {n}" for n in notes])


def finish(summary):
    summary += ["", *[f"- **FAIL** {p}" for p in problems]] if problems else ["- every rule held"]
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as f:
            f.write("\n".join(summary) + "\n")
    print("\n".join(summary))
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()

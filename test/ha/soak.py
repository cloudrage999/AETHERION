#!/usr/bin/env python3
"""Long run: the resilient installation of compose.yaml under steady work, watched for what only
shows after hours.

Clients sign in and out, request changes to a real PostgreSQL, run discovery, read every list of the
API, hold event streams open and drop them. Every few seconds the run measures each process (memory,
open files, goroutines), the database (connections, size, forgotten transactions) and the work
(jobs and events that nobody picks up). At the end it compares the last quarter of the run with the
second one. The first quarter does not count: caches and pools fill then.

  test/ha/soak.py 300      minutes; 3 is enough to see that the exercise itself works

Environment as for run.py. Needs Docker and root (or sudo, to read /proc). Standard library only.
"""
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import run as ha

ROUTES = os.path.join(ha.ROOT, "api", "openapi.yaml")
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))
stop = threading.Event()
lock = threading.Lock()
took = []    # (time, kind, seconds)
errors = {}  # text: count


def timed(kind, method, path, body=None, token=None, headers=None, ok=(200,)):
    t = time.time()
    try:
        out = ha.call(method, path, body, token, headers, timeout=30)
    except urllib.error.HTTPError as e:
        out = None
        if e.code not in ok:
            note(f"{kind}: {method} {re.sub('[0-9a-f-]{36}', 'ID', path)}: {e.code} {e.read()[:150].decode(errors='replace')}")
    except OSError as e:
        out = None
        note(f"{kind}: {method} {path}: {e}")
    with lock:
        took.append((t, kind, time.time() - t))
    return out


def note(text):
    text = re.sub(r'"request_id":"[^"]*"', "", text)
    with lock:
        errors[text] = errors.get(text, 0) + 1


def lists():
    """Every GET of an organization that needs nothing but the organization."""
    spec, path, out = open(ROUTES, encoding="utf8").read(), None, []
    for line in spec.splitlines():
        m = re.match(r"^  (/\S+):\s*$", line)
        if m:
            path = m[1]
        elif re.match(r"^    get:", line) and path and path.startswith("/orgs/{org}") and path.count("{") == 1 and "stream" not in path:
            out.append("/api/v1" + path.replace("{org}", "acme"))
    return out


def guarded(f, *args):
    try:
        f(*args)
    except Exception as e:  # noqa: BLE001 - a client that stops would make the rest of the run worthless
        ha.problem(f"the client '{f.__name__}' stopped: {type(e).__name__}: {e}")


# ---- what people and machines do ----

def changes(token, conn):
    """A schema is made again and again under 40 names, so the target stays small."""
    n = 0
    while not stop.is_set():
        n += 1
        timed("change", "POST", "/api/v1/orgs/acme/changes", {"connection_id": conn, "operation": "postgres.create_schema", "environment": "development",
              "title": f"soak {n}", "params": {"database": "postgres", "schema": f"soak_{n % 40}"}}, token, {"Idempotency-Key": f"soak-{n}"})
        stop.wait(3)


def discoveries(token, conn):
    while not stop.is_set():
        timed("discovery", "POST", f"/api/v1/orgs/acme/connections/{conn}/discover", {}, token, ok=(200, 409))
        stop.wait(20)


def reader(token):
    paths = lists()
    while not stop.is_set():
        for p in paths:
            if stop.is_set():
                return
            # Some lists need a query or something to be set up first and say so with 4xx; that is an answer.
            timed("read", "GET", p, token=token, ok=(400, 404, 409, 422, 424))
            stop.wait(0.05)


def people():
    """Somebody signs in, looks around with a live event stream open, and signs out or just leaves."""
    n = 0
    while not stop.is_set():
        n += 1
        a = timed("sign in", "POST", "/api/v1/auth/login", {"email": "admin@aetherion.local", "password": ha.PASSWORD})
        if a:
            try:
                req = urllib.request.Request(f"{ha.URL}/api/v1/orgs/acme/events/stream", headers={"authorization": "Bearer " + a["token"]})
                with DIRECT.open(req, timeout=10) as r:
                    r.read(1)
            except OSError:
                pass  # an event may not come in time; the connection is dropped either way
            timed("read", "GET", "/api/v1/me", token=a["token"])
            if n % 2:
                timed("sign out", "POST", "/api/v1/auth/logout", token=a["token"], ok=(204,))
        stop.wait(4)


# ---- what is measured ----

def process(service, pid):
    status = ha.sh(*ha.SUDO, "cat", f"/proc/{pid}/status")
    return {"memory MB": int(re.search(r"VmRSS:\s+(\d+)", status)[1]) / 1024,
            "open files": len(ha.sh(*ha.SUDO, "ls", f"/proc/{pid}/fd").split())}


def gauges(ip):
    with DIRECT.open(f"http://{ip}:8080/metrics", timeout=10) as r:
        text = r.read().decode()
    return {"goroutines": float(re.search(r"^go_goroutines (\S+)", text, re.M)[1]),
            "heap MB": float(re.search(r"^go_memstats_heap_inuse_bytes (\S+)", text, re.M)[1]) / 1e6}


DATABASE = """SELECT json_build_object(
  'connections', (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()),
  'size MB', pg_database_size(current_database())/1048576,
  'forgotten transactions', (SELECT count(*) FROM pg_stat_activity WHERE state LIKE 'idle in transaction%' AND state_change < now()-interval '30 seconds'),
  'jobs nobody takes', (SELECT count(*) FROM jobs WHERE status='queued' AND next_run_at < now()-interval '2 minutes'),
  'jobs with a dead worker', (SELECT count(*) FROM jobs WHERE status='leased' AND lease_expires_at < now()-interval '2 minutes'),
  'changes that hang', (SELECT count(*) FROM change_requests WHERE status IN ('planning','approved','executing','executed','verifying') AND updated_at < now()-interval '5 minutes'),
  'events not delivered', (SELECT count(*) FROM outbox WHERE delivered_at IS NULL AND occurred_at < now()-interval '2 minutes'))"""
NEVER = ("forgotten transactions", "jobs nobody takes", "jobs with a dead worker", "changes that hang", "events not delivered")
# How much more the last quarter may have than the second one: a share, and at least this much.
# The memory of a control plane swings by 200 MB, because checking one password takes 64 MB and the
# memory goes back to the system late. Its heap in use shows a leak much earlier.
GROWTH = {"memory MB": (0.25, 40), "heap MB": (0.5, 30), "open files": (0.2, 15), "goroutines": (0.2, 40), "connections": (0.2, 10)}


def verdict(samples, began, ended):
    """samples: {(who, what): [(time, value)]}"""
    span, rows = ended - began, []
    for (who, what), xs in sorted(samples.items()):
        if what not in GROWTH:
            continue
        # The lowest values count: memory rises until it is collected, and a leak raises the floor.
        part = [sorted(v for t, v in xs if began + span * a <= t < began + span * b) for a, b in ((0.25, 0.5), (0.75, 1.01))]
        if not all(part):
            ha.problem(f"no measurements of {who} {what}")
            continue
        low = [statistics.mean(p[:max(1, len(p) // 4)]) for p in part]
        share, least = (0.5, 200) if what == "memory MB" and who in ha.REPLICAS else GROWTH[what]
        grew = low[1] - low[0]
        bad = grew > max(low[0] * share, least)
        rows.append((who, what, low[0], low[1], max(v for _, v in xs), bad))
        if bad:
            ha.problem(f"{who}: {what} grew from {low[0]:.0f} to {low[1]:.0f}")
    return rows


def speed(began, ended):
    span, rows = ended - began, []
    for kind in sorted({k for _, k, _ in took}):
        q = [sorted(s for t, k, s in took if k == kind and began + span * a <= t < began + span * b) for a, b in ((0.25, 0.5), (0.75, 1.01))]
        if min(len(x) for x in q) < 5:
            continue
        p = [x[int(len(x) * 0.95)] for x in q]
        rows.append((kind, sum(1 for _, k, _ in took if k == kind), p[0], p[1]))
        if p[1] > max(2 * p[0], p[0] + 0.5):
            ha.problem(f"{kind} became slow: 95% of the answers took under {p[0] * 1000:.0f} ms, later {p[1] * 1000:.0f} ms")
    return rows


def main():
    minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 3
    lines = ["## Long run", "", f"{minutes:.0f} minutes, 3 control planes and 3 workers in containers on one machine.", ""]
    try:
        token, conn = ha.up(slow=False)
        pids = {s: ha.sh("docker", "inspect", "-f", "{{.State.Pid}}", ha.box(s)).strip() for s in ha.REPLICAS + ha.WORKERS}
        ips = {s: ha.sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", ha.box(s)).strip() for s in ha.REPLICAS}
        began, samples, hung = time.time(), {}, {}
        threads = [threading.Thread(target=guarded, args=(f, *a), daemon=True) for f, a in
                   ((changes, (token, conn)), (discoveries, (token, conn)), (reader, (token,)), (reader, (token,)), (people, ()), (people, ()))]
        for t in threads:
            t.start()
        every, said = max(2, min(30, minutes * 60 / 40)), 0
        while time.time() < began + minutes * 60:
            now, seen = time.time(), {("database", k): v for k, v in json.loads(ha.psql(DATABASE)).items()}
            for s, pid in pids.items():
                for k, v in {**process(s, pid), **(gauges(ips[s]) if s in ips else {})}.items():
                    seen[s, k] = v
            for k, v in seen.items():
                samples.setdefault(k, []).append((now, v))
            for k in NEVER:
                # Twice in a row: one look can fall on the moment just before something is picked up.
                hung[k] = hung.get(k, 0) + 1 if seen["database", k] else 0
                if hung[k] == 2:
                    ha.problem(f"{seen['database', k]} {k}")
            if now - said > 60:
                said = now
                ha.say("  ".join(f"{s[-1]}:{seen[s, 'memory MB']:.0f}MB/{seen[s, 'open files']:.0f}f" for s in pids), f"db:{seen['database', 'size MB']:.0f}MB/{seen['database', 'connections']:.0f}c", f"requests:{len(took)} errors:{sum(errors.values())}")
            stop.wait(every)
        ended = time.time()
        stop.set()
        for t in threads:
            t.join(40)
        rows = verdict(samples, began, ended)
        lines += ["| | | second quarter | last quarter | highest |", "|---|---|--:|--:|--:|"]
        lines += [f"| {w} | {k} | {a:.0f} | {b:.0f} | {m:.0f} |{' **grows**' if bad else ''}" for w, k, a, b, m, bad in rows]
        lines += ["", "| requests | count | 95% under, second quarter | last quarter |", "|---|--:|--:|--:|"]
        lines += [f"| {k} | {n} | {a * 1000:.0f} ms | {b * 1000:.0f} ms |" for k, n, a, b in speed(began, ended)]
        for text, n in sorted(errors.items(), key=lambda x: -x[1])[:20]:
            ha.problem(f"{n} x {text}")
        # Everything that was asked for comes to an end.
        end = time.time() + 180
        while time.time() < end and (left := ha.psql("SELECT count(*) FROM change_requests WHERE status NOT IN ('" + "','".join(ha.DONE) + "')")) != "0":
            time.sleep(2)
        if left != "0":
            ha.problem(f"{left} changes did not end")
        done = ha.psql("SELECT string_agg(status||' '||n, ', ') FROM (SELECT status, count(*) n FROM change_requests GROUP BY 1 ORDER BY 2 DESC) x")
        biggest = ha.psql("SELECT string_agg(relname||' '||kb||' KB', ', ') FROM (SELECT relname, pg_total_relation_size(relid)/1024 kb FROM pg_stat_user_tables ORDER BY 2 DESC LIMIT 6) x")
        size = samples["database", "size MB"]
        lines += ["", f"- changes: {done}", f"- database: {size[0][1]:.0f} MB at the start, {size[-1][1]:.0f} MB at the end; largest tables: {biggest}"]
        ha.check_logs()
    except Exception as e:  # noqa: BLE001 - the stack is always removed, and the reason shown
        ha.problem(f"{type(e).__name__}: {e}")
    finally:
        stop.set()
        ha.down()
    ha.finish(lines)


if __name__ == "__main__":
    main()

"""The steps of scripts/upgrade-test.sh: what an installation held and did before an upgrade must
still be there and still work after it. Standard library only."""
import json
import os
import sys
import time
import urllib.error
import urllib.request

STATE, STEP, URL = sys.argv[1:4]
EMAIL, PASSWORD = os.environ["AETHER_BOOTSTRAP_ADMIN_EMAIL"], os.environ["AETHER_BOOTSTRAP_ADMIN_PASSWORD"]
DONE = {"succeeded", "failed", "verification_failed", "inconclusive", "policy_denied", "cancelled", "rejected", "partially_applied"}


def call(method, path, body=None, token=None, want=None):
    req = urllib.request.Request(URL + "/api/v1" + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json", **({"authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            status, out = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, out = e.code, e.read()
    if status != want if want else status >= 300:
        sys.exit(f"FAIL {method} {path}: {status} {out[:400]!r}")
    return json.loads(out) if out else None


def check(ok, what, detail=""):
    if not ok:
        sys.exit(f"FAIL {what} {detail}")
    print("ok  ", what, flush=True)


def login(email=EMAIL, password=PASSWORD):
    return call("POST", "/auth/login", {"email": email, "password": password})["token"]


def resume(token):
    """The token from before the upgrade, or a new one when a migration ended every session. Migration
    0116 does, because it changes what a session may do."""
    try:
        with urllib.request.urlopen(urllib.request.Request(URL + "/api/v1/me", headers={"authorization": "Bearer " + token}), timeout=30):
            return token, "a session from before the upgrade still works"
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
    return login(), "sessions from before the upgrade were ended, and people sign in again"


def settle(org, token, cid, until=DONE):
    for _ in range(150):
        c = call("GET", f"{org}/changes/{cid}", token=token)
        if c["status"] in until:
            return c
        time.sleep(0.4)
    sys.exit(f"FAIL change {cid} is still {c['status']}")


def scale(org, token, conn, n, environment="development"):
    return call("POST", f"{org}/changes", {"connection_id": conn, "operation": "simulated.scale_deployment", "environment": environment,
                                           "params": {"deployment": "checkout", "replicas": n}}, token)["id"]


def ids(items):
    return sorted(x["id"] for x in items)


def snapshot(org, token):
    """What must be the same after the upgrade."""
    c = call("GET", f"{org}/changes/{s['done']}", token=token)
    return {"change": {k: c[k] for k in ("status", "operation", "params", "plan", "verification", "created_at")},
            "connections": ids(call("GET", f"{org}/connections", token=token)["items"]),
            "members": sorted(m["email"] for m in call("GET", f"{org}/members", token=token)["items"])}


if STEP == "seed":
    me = call("POST", "/auth/login", {"email": EMAIL, "password": PASSWORD})
    token, org = me["token"], "/orgs/" + me["orgs"][0]["slug"]
    s = {"token": token, "org": org}
    s["conn"] = next(c["id"] for c in call("GET", f"{org}/connections", token=token)["items"] if c["provider"] == "simulated")
    s["operator"] = {"email": "operator@upgrade.test", "password": os.urandom(12).hex()}
    call("POST", f"{org}/members", {**s["operator"], "display_name": "Operator", "role": "operator"}, token)
    s["secret"] = call("POST", f"{org}/secrets", {"name": "upgrade-test", "value": "kept"}, token)["ref"]
    s["done"] = scale(org, token, s["conn"], 5)
    check(settle(org, token, s["done"])["status"] == "succeeded", "old version: a change succeeded")
    s["waiting"] = scale(org, login(**s["operator"]), s["conn"], 6, "production")
    check(settle(org, token, s["waiting"], {"awaiting_approval"}), "old version: a production change waits for approval")
    s["before"] = snapshot(org, token)
    with open(STATE, "w") as f:
        json.dump(s, f)
    sys.exit()

with open(STATE) as f:
    s = json.load(f)
org, conn = s["org"], s["conn"]
token, how = resume(s["token"])

if STEP == "both":
    check(login(), "the old control plane still signs people in on the migrated database")
    check(settle(org, token, scale(org, token, conn, 7))["status"] == "succeeded", "the old control plane and worker still run a change")
elif STEP == "old-worker":
    check(call("GET", "/me", token=token)["user"]["email"] == EMAIL, how)
    after = snapshot(org, token)
    for k, v in s["before"].items():
        check(after[k] == v, f"{k} as before", f"\n{v}\n{after[k]}")
    # The simulated target lives in the worker's memory, so the worker of this step sees another
    # state than the one that made the plan. A version that holds execution to the approved plan
    # then plans again and asks for a second approval.
    c = settle(org, token, s["waiting"], {"awaiting_approval"})
    for _ in range(2):
        replans = c.get("replans", 0)
        call("POST", f"{org}/changes/{c['id']}/approve", {"comment": "after the upgrade"}, token)
        for _ in range(150):
            c = call("GET", f"{org}/changes/{c['id']}", token=token)
            if c["status"] in DONE or (c["status"] == "awaiting_approval" and c.get("replans", 0) > replans):
                break
            time.sleep(0.4)
        if c["status"] in DONE:
            break
    check(c["status"] == "succeeded", "a change planned before the upgrade is approved and run after it, by an old worker", c["status"])
elif STEP == "new":
    check(login(**s["operator"]), "people sign in with their old passwords")
    c = call("POST", f"{org}/connections", {"name": "after-upgrade", "provider": "simulated", "config": {}, "secret_ref": s["secret"]}, token)
    c = c.get("connection", c)
    call("POST", f"{org}/connections/{c['id']}/discover", {}, token)
    for _ in range(100):  # discovery makes the worker ask for the decrypted secret
        c = next(x for x in call("GET", f"{org}/connections", token=token)["items"] if x["id"] == c["id"])
        if c["status"] not in ("new", "discovering"):
            break
        time.sleep(0.3)
    check(c["status"] == "connected", "a secret stored before the upgrade still opens for a connection", c["status"])
    check(settle(org, token, scale(org, token, conn, 8))["status"] == "succeeded", "new version: a change succeeded")
    v = call("GET", f"{org}/audit/verify", token=token)
    check(v["valid"] is True, "the audit chain is intact across both versions", v)

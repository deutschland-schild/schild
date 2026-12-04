#!/usr/bin/env python3
"""c17: one client through the balancer, the real path. TEST ONLY.

load-2 is the client. It sends failed sign-ins to the website through the public address of the balancer, one
every 3 s, each on a new connection, so the balancer deals them out over the gateways. The gateways see the
public address of load-2 (the balancer names it in the PROXY header) and block that address. Nothing else uses
load-2 in this run. The block is lifted at the end. The address itself is in no result: it reads "load-2".
"""
import json
import time

from lib import GATEWAYS, LOADS, SITE, Results, dashboards, each, ssh
from scn import BLOCK_FIELDS, N, NAMES, call, listed

R = Results("c17")

CLIENT = r'''python3 - <<'PY'
import json, ssl, time, http.client
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def one(method, path, body=None):
    try:
        c = http.client.HTTPSConnection("%(site)s", 443, timeout=6, context=ctx)
        c.request(method, path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0 (measure MVP-39)", "Connection": "close"})
        r = c.getresponse(); b = r.read(); c.close()
        return r.status, ("Kurze Pause" in b.decode("utf-8", "replace")), r.getheader("X-Schild-Incident")
    except Exception as e:
        return 0, False, repr(e)
mode = "%(mode)s"
out = []
if mode == "sign-ins":
    for i in range(%(n)d):
        t = time.time()
        st = one("POST", "/login", "username=balancer-client&password=wrong-on-purpose")
        out.append(st)
        if st[0] == 403:
            break
        time.sleep(max(0, 3.0 - (time.time() - t)))
else:
    for i in range(%(n)d):
        out.append(one("GET", "/self/w"))
print(json.dumps(out))
PY'''


def client(mode, n):
    rc, out = ssh(LOADS[1]["ip"], CLIENT % {"site": SITE, "mode": mode, "n": n}, timeout=120)
    try:
        return json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return [[0, False, out[-200:]]]


def foreign(lists):
    """The blocks of an address that is no test address of 198.18.0.0/15: that of load-2."""
    out = {}
    for name, l in zip(NAMES, lists):
        rows = [b for a, b in (l or {}).items() if not a.startswith("198.18.") and not a.startswith("198.19.")]
        out[name] = [{f: b.get(f) for f in BLOCK_FIELDS if f in b} for b in rows]
    return out


def main():
    D, logins = dashboards()
    before = client("pages", 8)
    R.check("17.00", "before: 8 requests of load-2 through the balancer, each on a new connection, answer 200", all(x[0] == 200 for x in before),
            {"statuses": [x[0] for x in before]})
    got = client("sign-ins", 9)
    time.sleep(1)
    lists, totals = listed(D)
    f = foreign(lists)
    passed = sum(1 for x in got if x[0] == 401)
    R.check("17.01", "load-2 sends failed sign-ins through the balancer, one every 3 s: it is blocked; sign-ins the application answered before the "
            "block, against the threshold of 5", got[-1][0] == 403 and 5 <= passed <= 6,
            {"statuses": [x[0] for x in got], "answered_by_the_application": passed, "the_refusal_shows_kurze_pause": got[-1][1],
             "the_refusal_names_an_incident": bool(got[-1][2]) and got[-1][0] == 403})
    one = [v[0] if len(v) == 1 else None for v in f.values()]
    R.check("17.02", "every gateway lists one block for the address of load-2, the same on all: scenario login_bruteforce, level 1, 900 s",
            all(x is not None for x in one) and len(set(json.dumps({k: x[k] for k in ("incident", "scenario", "node", "level", "duration_s", "until")}, sort_keys=True)
                                                         for x in one if x)) == 1 and all(x["scenario"] == "login_bruteforce" and x["level"] == 1 and x["duration_s"] == 900 for x in one if x),
            {"per_gateway": f})
    after = client("pages", 16)
    R.check("17.03", "16 requests of load-2 through the balancer, each on a new connection (two for every gateway in turn): all refused with 403 and "
            "the page \"Kurze Pause\"", all(x[0] == 403 and x[1] for x in after), {"statuses": [x[0] for x in after], "kurze_pause": sum(1 for x in after if x[1])})
    inc = next((x["incident"] for x in one if x), None)
    node = next((x.get("node") for x in one if x), None)
    on = (NAMES.index(node) + 3) % N if node in NAMES else 0
    st = D[on].unblock(inc)[0] if inc else 0
    time.sleep(1.5)
    again = client("pages", 16)
    lists, totals2 = listed(D)
    R.check("17.04", "the block is lifted on another gateway than the one that decided it; 1.5 s later 16 requests of load-2 through the balancer answer "
            "200 and no gateway lists the block", st == 200 and all(x[0] == 200 for x in again) and all(not v for v in foreign(lists).values()),
            {"decided_by": node, "lifted_on": NAMES[on], "lift_status": st, "statuses": [x[0] for x in again],
             "still_listed": sum(len(v) for v in foreign(lists).values())})


main()

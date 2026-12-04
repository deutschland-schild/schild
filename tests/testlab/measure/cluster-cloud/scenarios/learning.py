#!/usr/bin/env python3
"""The learning period of the gateways: shows it, or ends it. TEST ONLY, and nothing an operator would do.

    learning.py status    `learning_until` of every gateway (GET /behaviour/settings) and the members it sees
    learning.py end       sets the stored first start of every gateway back by 15 days

Scenarios block only 14 days after the first start of a gateway (`behaviour.distributed.learning_days`, at least
14). The released binary has no switch that ends the period earlier. The first start is the value of the key
`installed_at_v1` in the table `kv` of /var/lib/schild/schild.db (SQLite), a time as RFC 3339 text, kept per
gateway and never shared with the cluster. `end` stops schild on every gateway, writes that one value as the user
of the service, and starts schild again. No clock of a server is moved: the cluster takes a gateway with a wrong
clock out of traffic.
"""
import http.client
import sys
import time

from lib import GATEWAYS, HEALTH_PORT, Results, dashboards, each, now, ssh
from scn import NAMES, learning, members

WRITE = r'''runuser -u schild -- python3 -c '
import sqlite3, datetime
db = sqlite3.connect("/var/lib/schild/schild.db", timeout=20)
old = db.execute("select typeof(v), v from kv where k = ?", ("installed_at_v1",)).fetchone()
new = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
db.execute("update kv set v = ? where k = ?", (new.encode(), "installed_at_v1"))
db.commit()
got = db.execute("select typeof(v), v from kv where k = ?", ("installed_at_v1",)).fetchone()
print(old[0], bytes(old[1]).decode(), "->", got[0], bytes(got[1]).decode())
db.close()' '''


def ready(g):
    try:
        c = http.client.HTTPConnection(g["ip"], HEALTH_PORT, timeout=1)
        c.request("GET", "/readyz")
        return c.getresponse().status
    except OSError:
        return 0


def status(R, cid, over):
    D, logins = dashboards()
    lu = learning(D)
    ms = members(D)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    is_over = [bool(v.get("learning_until")) and v["learning_until"] < stamp for v in lu.values()]
    R.check(cid, "the learning period of every gateway is %s (`learning_until` of GET /behaviour/settings)" % ("over" if over else "not over"),
            all(x == over for x in is_over), {"now": stamp, "installed_at": {n: v.get("installed_at") for n, v in lu.items()},
                                              "learning_until": {n: v.get("learning_until") for n, v in lu.items()}})
    R.check(cid + "b", "every gateway sees %d members, all ok, and the group is active" % len(GATEWAYS),
            all(m["members"] == len(GATEWAYS) and m["ok"] == len(GATEWAYS) and m["state"] == "active" for m in ms.values()), ms)
    return D


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "status":
        status(Results("learning-status"), "L.00", "--over" in sys.argv)
        return
    R = Results("learning")
    status(R, "L.00", False)
    t0 = now()
    stop = each(GATEWAYS, lambda g: ssh(g["ip"], "systemctl stop schild; systemctl is-active schild", 120)[1].strip())
    wrote = each(GATEWAYS, lambda g: ssh(g["ip"], WRITE, 60))
    start = each(GATEWAYS, lambda g: ssh(g["ip"], "systemctl start schild; systemctl is-active schild", 60)[1].strip())
    t1 = now()
    up = [0] * len(GATEWAYS)
    while now() - t1 < 120 and not all(x == 200 for x in up):
        up = each(GATEWAYS, ready)
        time.sleep(0.2)
    R.check("L.01", "schild stopped on every gateway, the first start (`installed_at_v1` in the table kv of schild.db) set back by 15 days, schild "
            "started, every gateway ready again", all(rc == 0 for rc, _ in wrote) and all(x == 200 for x in up),
            {"after_stop": dict(zip(NAMES, stop)), "value_before_and_after": {n: out.strip() for n, (rc, out) in zip(NAMES, wrote)},
             "after_start": dict(zip(NAMES, start)), "listen_health": dict(zip(NAMES, up)), "schild_down_for_s": round(t1 - t0, 1),
             "ready_s_after_the_start": round(now() - t1, 1)})
    time.sleep(8)
    status(R, "L.02", True)
    notes = each(GATEWAYS, lambda g: ssh(g["ip"], "schild cluster status | head -14")[1].splitlines())
    R.check("L.03", "`schild cluster status` on gw-1 after the change", "info", notes[0])


main()

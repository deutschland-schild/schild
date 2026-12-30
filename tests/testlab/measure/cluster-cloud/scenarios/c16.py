#!/usr/bin/env python3
"""c16: `kill -9` of one gateway while blocks of scenarios run. What does it hold when it is ready again? TEST ONLY.

    c16.py [gateway number]    default 5

The blocks are those that earlier scenarios (c12 to c15) left: blocks that schild set itself, of 15 minutes or
1 hour. A block of that length is not written to the gateway's own database; it comes back from the cluster.
The schild process gets SIGKILL, systemd starts it again. load-1 asks the health port every 50 ms. At the first 200
it asks the gateway, as a visitor, for every client that was blocked before the kill.
"""
import calendar
import http.client
import sys
import time

from lib import GATEWAYS, HEALTH_PORT, Results, dashboards, each, get, now, ssh
from scn import BLOCK_FIELDS, N, NAMES, listed, members

R = Results("c16")
VICTIM = int(sys.argv[1]) - 1 if len(sys.argv) > 1 else 4


def ready(g):
    try:
        c = http.client.HTTPConnection(g["ip"], HEALTH_PORT, timeout=1)
        c.request("GET", "/readyz")
        return c.getresponse().status
    except OSError:
        return 0


def epoch(ts):
    return calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))


def main():
    D, logins = dashboards()
    v = GATEWAYS[VICTIM]
    lists, totals = listed(D)
    ref = lists[0] or {}
    # blocks of the test clients that run for at least two more minutes, so none ends during the scenario
    mine = {a: b for a, b in ref.items() if a.startswith("198.1") and b.get("source") == "scenario" and epoch(b["until"]) - time.time() > 120}
    own = [a for a, b in mine.items() if b.get("node") == v["name"]]
    R.check("16.00", "blocks that scenarios set run on every gateway; %s is ready" % v["name"], len(mine) > 0 and len(set(totals)) == 1 and ready(v) == 200,
            {"blocks_every_gateway_counts": totals, "blocks_used": len(mine), "decided_by_%s_itself" % v["name"]: len(own),
             "by_scenario": {s: sum(1 for b in mine.values() if b.get("scenario") == s) for s in sorted(set(b.get("scenario") for b in mine.values()))},
             "by_level": {str(l): sum(1 for b in mine.values() if b.get("level") == l) for l in sorted(set(b.get("level") for b in mine.values()))}})
    pid0 = ssh(v["ip"], "systemctl show -p MainPID --value schild")[1].strip()
    t_kill = now()
    ssh(v["ip"], "kill -9 %s" % pid0)
    answers, t_down, t_ready = [], None, None
    while now() - t_kill < 120:
        s = ready(v)
        answers.append((round(now() - t_kill, 2), s))
        if s != 200 and t_down is None:
            t_down = now()
        if s == 200 and t_down is not None:
            t_ready = now()
            break
        time.sleep(0.05)
    addrs = sorted(mine)
    codes = each(addrs, lambda a: get(v["ip"], "/self/k", claim=a), threads=32)
    t_asked = now()
    seq, prev = [], None
    for t, s in answers:
        if s != prev:
            seq.append([t, s])
            prev = s
    pid1 = ssh(v["ip"], "systemctl show -p MainPID -p NRestarts schild | tr '\\n' ' '")[1].strip()
    R.check("16.01", "%s killed with SIGKILL: systemd starts it again and it is ready" % v["name"], t_ready is not None,
            {"pid_before": pid0, "unit_after": pid1, "ready_after_s": None if t_ready is None else round(t_ready - t_kill, 2),
             "answers_of_listen_health_s_after_the_kill": seq[:12]})
    not_refused = [a for a, c in zip(addrs, codes) if c != 403]
    R.check("16.02", "at its first 200 it refuses every client a scenario had blocked before the kill (%d clients, asked within %.1f s)"
            % (len(addrs), t_asked - (t_ready or t_asked)), t_ready is not None and not not_refused,
            {"asked": len(addrs), "not_refused": len(not_refused), "answers": {str(c): codes.count(c) for c in set(codes)},
             "decided_by_the_killed_gateway_itself": len(own), "of_those_not_refused": sum(1 for a in own if a in not_refused)}, not_refused[:10])
    time.sleep(3)
    lists2, totals2 = listed(D)
    got = lists2[VICTIM] or {}
    fields = [f for f in BLOCK_FIELDS if f not in ("node_self", "firewall")]
    differs = [dict(address=a, before={f: mine[a].get(f) for f in fields}, after=None if a not in got else {f: got[a].get(f) for f in fields})
               for a in addrs if a not in got or any(got[a].get(f) != mine[a].get(f) for f in fields)]
    R.check("16.03", "3 s later the restarted gateway lists every one of these blocks as before the kill: incident, scenario, deciding gateway, level, "
            "duration, start and end", not differs, {"blocks": len(addrs), "differ_or_missing": len(differs), "blocks_every_gateway_counts": totals2,
                                                     "own_blocks_now_listed_as_decided_by": sorted(set(str(got.get(a, {}).get("node")) for a in own))}, differs[:10])
    others = each(addrs, lambda a: get(GATEWAYS[(VICTIM + 1) % N]["ip"], "/self/k", claim=a), threads=32)
    R.check("16.04", "no other gateway lost a block: the next gateway refuses every one of the clients, and every gateway counts the same number of blocks",
            all(c == 403 for c in others) and len(set(totals2)) == 1, {"answers_of_the_next_gateway": {str(c): others.count(c) for c in set(others)},
                                                                    "blocks_every_gateway_counts": totals2})
    ms = members(D)
    R.check("16.05", "every gateway sees %d members, all ok" % N, all(m["members"] == N and m["ok"] == N for m in ms.values()), ms)


main()

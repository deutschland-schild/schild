#!/usr/bin/env python3
"""c11: the control before the learning period ends. Clients cross the threshold of a scenario with their
requests spread over all gateways. Expected: no gateway blocks, and the scenario reports what it would have
done. TEST ONLY.

Three clients send 8 failed sign-ins each, one every 3 s (threshold: 5 in 1 minute). One client asks for 30 pages
that do not exist, ten a second (threshold: 20 in 1 minute).
"""
import random
import time

from lib import GATEWAYS, SEED, Results, dashboards
from scn import N, hits, learning, listed, block_rows, run, specs, statuses

R = Results("c11")
BASE = 1000


def main():
    rng = random.Random(SEED)
    D, logins = dashboards()
    lu = learning(D)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    R.check("11.00", "a session on every gateway; every gateway is in its learning period; the scenarios are in mode block",
            all(x == 200 for x in logins) and all((v.get("learning_until") or "") > stamp for v in lu.values()),
            {"now": stamp, "learning_until": {n: v.get("learning_until") for n, v in lu.items()},
             "mode": {k: v.get("mode") for k, v in (lu["gw-1"].get("scenarios") or {}).items()}})
    todo = specs("login_bruteforce", "sign-ins", "spread", 3, 3.0, BASE, rng, limit=8) + specs("path_probing", "pages", "spread", 1, 0.1, BASE + 100, rng, limit=30)
    rows = run(todo, par=2)
    time.sleep(5)
    lists, totals = listed(D)
    st = {r["address"]: statuses(r["address"]) for r in rows}
    R.check("11.01", "in the learning period no gateway refuses a client that crossed a threshold, during its requests or 5 s later, and none lists a block",
            all(not r["blocked"] for r in rows) and all(v == 200 for s in st.values() for v in s.values()) and all(t == 0 for t in totals),
            {"requests_sent": [r["requests_sent"] for r in rows], "statuses_of_the_requests": [sorted(set(r["statuses"])) for r in rows],
             "answer_of_every_gateway_5_s_later": [sorted(set(s.values())) for s in st.values()], "blocks_every_gateway_counts": totals}, rows)
    per = {r["address"]: hits(D, r["address"]) for r in rows}
    ok = all(isinstance(h, list) and any(x.get("action") == "observe" and x.get("would_action") == "block" and x.get("reason") == "learning" for x in h)
             for hs in per.values() for h in hs.values())
    R.check("11.02", "every gateway lists a hit of the scenario for every client: action observe, would have blocked, reason learning (GET /behaviour/hits)",
            ok, {"hits_listed_per_gateway": {a: {n: (len(h) if isinstance(h, list) else h) for n, h in hs.items()} for a, hs in per.items()},
                 "the_hits_gw_1_lists": {a: hs.get("gw-1") for a, hs in per.items()}}, per)
    lu = learning(D)
    R.check("11.03", "what every gateway counts for the scenarios in 24 h: hits and would-have-blocked (GET /behaviour/settings)", "info",
            {n: {k: [s.get("hits_24h"), s.get("would_block_24h")] for k, s in (v.get("scenarios") or {}).items() if k in ("login_bruteforce", "path_probing")}
             for n, v in lu.items()})
    R.checks.append({"id": "11.rows", "what": "every client of the scenario", "verdict": "info", "data": rows, "evidence": None})
    R.save()


main()

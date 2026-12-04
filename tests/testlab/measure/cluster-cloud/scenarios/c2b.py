#!/usr/bin/env python3
"""c2b, the case N1 of MVP-27: a block lifted on another gateway 0.2 to 1.0 s after it was set. Is any block left
in a list, or still refused, 5 s later? TEST ONLY.

200 addresses a round, at least two rounds. Four workers set and lift at the same time, so a round takes about
a minute. The lift is made with the incident number the block call answered, on a gateway that is not the one
the block was set on. A lift that the other gateway does not know yet (not 200) is called again until it is taken.
"""
import random
import sys
import threading
import time

from lib import GATEWAYS, SEED, Results, address, dashboards, each, get, now, summary

R = Results("c2b")
N = len(GATEWAYS)
ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 2
PER_ROUND = int(sys.argv[2]) if len(sys.argv) > 2 else 200
WORKERS = 4


def main():
    D, logins = dashboards()
    R.check("2b.00", "a session on every gateway", all(x == 200 for x in logins), {"login_status": logins})
    left_all = []
    for r in range(1, ROUNDS + 1):
        rows, lock = [], threading.Lock()

        def work(wk):
            rng = random.Random(SEED * 1000 + r * 10 + wk)
            for i in range(wk, PER_ROUND, WORKERS):
                a = address(1000 * r + i)
                k = rng.randrange(N)
                j = (k + 1 + rng.randrange(N - 1)) % N
                pause = rng.uniform(0.2, 1.0)
                st_b, js_b = D[k].block(a)
                inc = js_b.get("incident") if isinstance(js_b, dict) else None
                time.sleep(pause)
                t2 = now()
                st_u = D[j].unblock(inc)[0]
                row = {"address": a, "incident": inc, "set_on": GATEWAYS[k]["name"], "lifted_on": GATEWAYS[j]["name"], "pause_s": round(pause, 3),
                       "block_status": st_b, "lift_status": st_u}
                while st_u != 200 and now() - t2 < 5:
                    time.sleep(0.05)
                    st_u = D[j].unblock(inc)[0]
                    row["lift_answered_200_after_ms"] = round((now() - t2) * 1000, 1) if st_u == 200 else None
                with lock:
                    rows.append(row)

        ts = [threading.Thread(target=work, args=(wk,)) for wk in range(WORKERS)]
        t0 = now()
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        took = now() - t0
        time.sleep(5)
        addrs = [x["address"] for x in rows]
        listed = [set(d.blocks() or []) for d in D]
        pairs = [(g, a) for g in GATEWAYS for a in addrs]
        codes = each(pairs, lambda p: get(p[0]["ip"], "/self/n1", claim=p[1]), threads=24)
        refused = {g["name"]: [a for (gg, a), c in zip(pairs, codes) if gg is g and c == 403] for g in GATEWAYS}
        other = sorted(set(str(c) for c in codes if c not in (200, 403)))
        left = sorted(set(a for l in listed for a in addrs if a in l) | set(a for v in refused.values() for a in v))
        first_other = [x for x in rows if x["lift_status"] != 200]
        never = [x for x in rows if "lift_answered_200_after_ms" in x and x["lift_answered_200_after_ms"] is None]
        left_all += left
        data = {"round": r, "addresses": len(rows), "seconds": round(took, 1), "blocks_left": len(left),
                "listed_per_gateway": [sum(1 for a in addrs if a in l) for l in listed],
                "refused_per_gateway": {k: len(v) for k, v in refused.items()}, "answers_neither_200_nor_403": other,
                "block_calls_not_200": sum(1 for x in rows if x["block_status"] != 200),
                "lifts_first_answered_otherwise": len(first_other), "first_answers_otherwise": sorted(set(x["lift_status"] for x in first_other)),
                "ms_until_200_for_those": summary([x.get("lift_answered_200_after_ms") for x in first_other]),
                "lifts_never_answered_200": len(never)}
        R.check("2b.%02d" % r, "round %d: %d addresses, each blocked on one of %d gateways and lifted on another 0.2 to 1.0 s later: 5 s after the "
                "last lift no block of them is left on any gateway (not listed, not refused)" % (r, PER_ROUND, N),
                not left and not never and not data["block_calls_not_200"], data, [x for x in rows if x["address"] in left or x in never][:10])
    R.check("2b.10", "all rounds: blocks left (MVP-27 kill_if: a lifted block that stays on a node)", not left_all,
            {"blocks_left": len(left_all), "of": ROUNDS * PER_ROUND})


main()

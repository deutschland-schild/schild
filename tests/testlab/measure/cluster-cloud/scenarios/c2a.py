#!/usr/bin/env python3
"""c2a: a block set on one gateway, and a lift made on another: after how many milliseconds does every gateway
refuse the address, and let it in again? TEST ONLY.

Method: load-1 holds one kept TLS connection to the website port of every gateway. Each names the address in its
PROXY header and asks /self/w (answered by the gateway itself) every 2 ms. The block is set through the dashboard
API of one gateway. The time runs from the moment the call is sent to the first 403 of each gateway, on the clock
of load-1. The lift is made on another gateway, and the time runs to the first 200.
"""
import random
import sys
import time

from lib import GATEWAYS, SEED, Results, Watch, address, dashboards, now, summary

R = Results("c2a")
N = len(GATEWAYS)
BLOCKS = int(sys.argv[1]) if len(sys.argv) > 1 else 7 * N


def main():
    rng = random.Random(SEED)
    D, logins = dashboards()
    R.check("2a.00", "a session on every gateway", all(x == 200 for x in logins), {"login_status": logins})

    # control: an address nobody blocked is let in by every gateway for two seconds of the same polling
    w = Watch(GATEWAYS, address(60000), 403).open()
    got = w.wait(2.0)
    R.check("2a.01", "control: an address that nobody blocked is asked every 2 ms for 2 s on every gateway and never refused",
            not got and all(v == 200 for v in w.before.values()), {"first_answers": w.before, "refused_on": sorted(got)})

    rows = []
    for i in range(BLOCKS):
        a = address(i)
        k = i % N
        j = (k + 1 + rng.randrange(N - 1)) % N
        w = Watch(GATEWAYS, a, 403).open()
        t0 = now()
        st, js = D[k].block(a)
        t1 = now()
        seen = w.wait(10.0)
        inc = js.get("incident") if isinstance(js, dict) else None
        row = {"address": a, "set_on": GATEWAYS[k]["name"], "lifted_on": GATEWAYS[j]["name"], "block_status": st,
               "block_call_ms": round((t1 - t0) * 1000, 1), "before": w.before,
               "block_ms": {g["name"]: (round((seen[g["name"]] - t0) * 1000, 1) if g["name"] in seen else None) for g in GATEWAYS}}
        time.sleep(1.0)
        w = Watch(GATEWAYS, a, 200).open()
        t2 = now()
        st_u, js_u = D[j].unblock(inc)
        tries = 1
        while st_u != 200 and now() - t2 < 5:
            time.sleep(0.02)
            st_u, js_u = D[j].unblock(inc)
            tries += 1
        t3 = now()
        seen = w.wait(10.0)
        row.update({"lift_status": st_u, "lift_tries": tries, "lift_call_ms": round((t3 - t2) * 1000, 1), "refused_before_lift": w.before,
                    "lift_ms": {g["name"]: (round((seen[g["name"]] - t2) * 1000, 1) if g["name"] in seen else None) for g in GATEWAYS}})
        rows.append(row)
        print(i, row["set_on"], sorted(row["block_ms"].values(), key=lambda x: x or 1e9), row["lifted_on"],
              sorted(row["lift_ms"].values(), key=lambda x: x or 1e9), flush=True)

    def others(kind, by):
        return [v for r in rows for n, v in r[kind].items() if n != r[by]]

    def own(kind, by):
        return [r[kind][r[by]] for r in rows]

    bo, lo = others("block_ms", "set_on"), others("lift_ms", "lifted_on")
    worst_b = [max((v if v is not None else 1e9) for n, v in r["block_ms"].items() if n != r["set_on"]) for r in rows]
    worst_l = [max((v if v is not None else 1e9) for n, v in r["lift_ms"].items() if n != r["lifted_on"]) for r in rows]
    calls_ok = all(r["block_status"] == 200 and r["lift_status"] == 200 for r in rows)
    R.check("2a.02", "%d blocks, each set on one of %d gateways in turn: every call answers 200, every address was let in before"
            % (BLOCKS, N), calls_ok and all(v == 200 for r in rows for v in r["before"].values()),
            {"block_status": sorted(set(r["block_status"] for r in rows)), "lift_status": sorted(set(r["lift_status"] for r in rows)),
             "block_call_ms": summary([r["block_call_ms"] for r in rows]), "lift_call_ms": summary([r["lift_call_ms"] for r in rows]),
             "lifts_that_needed_more_than_one_call": sum(1 for r in rows if r["lift_tries"] > 1)},
            [r for r in rows if r["block_status"] != 200 or r["lift_status"] != 200][:5])
    R.check("2a.10", "ms from the block call until each of the other %d gateways refuses the address (%d times)" % (N - 1, len(bo)),
            "number", summary(bo))
    R.check("2a.11", "ms from the block call until the last of the other gateways refuses the address, per block", "number", summary(worst_b))
    R.check("2a.12", "ms from the block call until the gateway it was set on refuses the address", "number", summary(own("block_ms", "set_on")))
    R.check("2a.13", "every block was refused by every gateway within 1 s (MVP-27 must: a block holds on every node within 1 s at p95)",
            all(v is not None and v <= 1000 for v in bo), {"not_refused_within_10_s": sum(1 for v in bo if v is None),
                                                           "over_1_s": sum(1 for v in bo if v is not None and v > 1000), "of": len(bo)},
            [r for r in rows if any(v is None or v > 1000 for v in r["block_ms"].values())][:5])
    R.check("2a.20", "ms from the lift call (made on another gateway than the block) until each of the other %d gateways lets the address in (%d times)"
            % (N - 1, len(lo)), "number", summary(lo))
    R.check("2a.21", "ms from the lift call until the last of the other gateways lets the address in, per lift", "number", summary(worst_l))
    R.check("2a.22", "ms from the lift call until the gateway it was made on lets the address in", "number", summary(own("lift_ms", "lifted_on")))
    R.check("2a.23", "every lift was followed by every gateway within 1 s", all(v is not None and v <= 1000 for v in lo),
            {"not_let_in_within_10_s": sum(1 for v in lo if v is None), "over_1_s": sum(1 for v in lo if v is not None and v > 1000), "of": len(lo)},
            [r for r in rows if any(v is None or v > 1000 for v in r["lift_ms"].values())][:5])
    per = {g["name"]: summary([r["block_ms"][g["name"]] for r in rows if r["set_on"] != g["name"]]) for g in GATEWAYS}
    R.check("2a.30", "ms until refused, per receiving gateway", "number", per)
    time.sleep(3)
    left = [len(d.blocks() or []) for d in D]
    R.check("2a.40", "3 s after the last lift no gateway lists a block", all(x == 0 for x in left), {"blocks_listed_per_gateway": left})
    R.checks.append({"id": "2a.rows", "what": "every block and lift of the scenario", "verdict": "info", "data": rows, "evidence": None})
    R.save()


main()

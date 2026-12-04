#!/usr/bin/env python3
"""c2c: blocks set at 10, 50 and 200 a second for 30 s each on one gateway, under steady load through the
balancer. Do all arrive on every gateway, how late, and does the latency of the load change? TEST ONLY.

The blocks are set through the dashboard API of gw-1 (contracts/cluster.md, section 13: a node hands at most 200
new blocks a second to the group). Two of them every second are watched on the seven other gateways as in c2a.
After a phase the count of running blocks of every gateway (`total` of GET /blocks; the list itself ends at 500
items) is read until every gateway counts every block of the phase. Then 150 blocks of the phase, drawn with the
seed, are asked for on every gateway as a visitor.
The load runs on load-2 (loadgen through the balancer); load-1 sets the blocks and watches.
"""
import random
import sys
import threading
import time

from lib import GATEWAYS, LOADS, SEED, Results, get, LoadRun, Watch, address, dashboards, each, load_sum, loadgen_cmd, now, summary, usage, usage_diff

R = Results("c2c")
N = len(GATEWAYS)
SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 30
RATES = [int(x) for x in sys.argv[2].split(",")] if len(sys.argv) > 2 else [0, 10, 50, 200]
LOAD_RATE = 2000
WORKERS = 48
ORIGIN = 0


def phase(D, rate, base):
    name = "no blocks" if rate == 0 else "%d blocks a second" % rate
    before = each(D, lambda d: d.block_total())
    u0 = each(GATEWAYS, usage)
    load = LoadRun(loadgen_cmd(SECONDS + 6, LOAD_RATE, 128, "c2c%d" % rate, timeline=True), LOADS[1:2])
    time.sleep(3)
    total = rate * SECONDS
    sent, watches, lock = [], [], threading.Lock()
    every = max(1, rate // 2)
    t0 = now()

    def work(wk):
        for i in range(wk, total, WORKERS):
            due = t0 + i / float(rate)
            d = due - now()
            if d > 0:
                time.sleep(d)
            a = address(base + i)
            w = None
            if i % every == 0:
                w = Watch(GATEWAYS[1:], a, 403, pause=0.005).open()
            t1 = now()
            st, js = D[ORIGIN].block(a)
            t2 = now()
            with lock:
                sent.append({"address": a, "status": st, "late_ms": (t1 - due) * 1000, "call_ms": (t2 - t1) * 1000, "at": t1 - t0, "acked": t2})
                if w:
                    watches.append((w, t1, a))

    ts = [threading.Thread(target=work, args=(wk,)) for wk in range(min(WORKERS, max(1, total)))]
    if total:
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    else:
        time.sleep(SECONDS)
    t_end = now()
    want = set(x["address"] for x in sent if x["status"] == 200)
    # how long until every gateway counts every block of the phase
    complete, counts = None, []
    if total:
        while now() - t_end < 90:
            totals = each(D, lambda d: d.block_total())
            counts = [None if t is None or b is None else t - b for t, b in zip(totals, before)]
            if all(c is not None and c >= len(want) for c in counts):
                complete = now() - t_end
                break
            time.sleep(0.25)
    sample = random.Random(SEED + rate).sample(sorted(want), min(150, len(want)))
    pairs = [(g, a) for g in GATEWAYS for a in sample]
    codes = each(pairs, lambda p: get(p[0]["ip"], "/self/s", claim=p[1]), threads=24)
    not_refused = [(g["name"], a, c) for (g, a), c in zip(pairs, codes) if c != 403]
    seen = [(w.wait(max(0.0, 20.0 - (now() - t1))), t1, a) for w, t1, a in watches]
    lat = [(s[g["name"]] - t1) * 1000 if g["name"] in s else None for s, t1, a in seen for g in GATEWAYS[1:]]
    ld = load_sum(load.result())
    u1 = each(GATEWAYS, usage)
    made = len(sent) / max(1e-9, max([x["at"] for x in sent] or [1])) if sent else 0
    data = {"phase": name, "blocks_asked": total, "block_calls_200": len(want), "other_statuses": sorted(set(x["status"] for x in sent if x["status"] != 200)),
            "blocks_a_second_made": round(made, 1), "call_started_late_ms": summary([x["late_ms"] for x in sent]),
            "block_call_ms": summary([x["call_ms"] for x in sent]),
            "watched_blocks": len(seen), "ms_until_refused_on_the_other_gateways": summary(lat),
            "watched_not_refused_within_20_s": sum(1 for v in lat if v is None), "watched_over_1_s": sum(1 for v in lat if v is not None and v > 1000),
            "blocks_counted_before": before, "blocks_of_the_phase_counted_per_gateway": counts,
            "every_list_complete_s_after_the_last_call": None if complete is None else round(complete, 2),
            "sampled_blocks_asked_on_every_gateway": len(sample), "sampled_not_refused": len(not_refused), "not_refused": not_refused[:10],
            "load": ld, "gateways": {g["name"]: usage_diff(a, b) for g, a, b in zip(GATEWAYS, u0, u1)}}
    return data


def main():
    D, logins = dashboards()
    R.check("2c.00", "a session on every gateway", all(x == 200 for x in logins), {"login_status": logins})
    out, base = [], 100000
    for k, rate in enumerate(RATES):
        d = phase(D, rate, base)
        base += rate * SECONDS
        out.append(d)
        if rate == 0:
            R.check("2c.01", "%d s of load at %d requests a second through the balancer, no blocks set: the baseline" % (SECONDS + 6, LOAD_RATE),
                    "number", d)
            continue
        ok = (d["block_calls_200"] == d["blocks_asked"] and d["every_list_complete_s_after_the_last_call"] is not None
              and d["watched_not_refused_within_20_s"] == 0 and d["sampled_not_refused"] == 0)
        R.check("2c.%02d" % (10 + k), "%s for %d s on gw-1 under that load: every call answers 200, every gateway counts every block, every watched "
                "block is refused on the seven others, and so is a sample of 150 on all eight afterwards" % (d["phase"], SECONDS), ok, d)
        R.check("2c.%02d" % (20 + k), "%s: watched blocks refused on the other gateways within 1 s (MVP-27 must: within 1 s at p95)" % d["phase"],
                d["watched_over_1_s"] == 0 and d["watched_not_refused_within_20_s"] == 0,
                {"ms": d["ms_until_refused_on_the_other_gateways"], "over_1_s": d["watched_over_1_s"], "not_within_20_s": d["watched_not_refused_within_20_s"]})
    b = out[0]["load"] if RATES[0] == 0 else None
    R.check("2c.30", "latency of the load (ms) and failed requests per phase", "number",
            [{"phase": d["phase"], "requests_per_s": d["load"].get("requests_per_s"), "failed": d["load"].get("failed"), "codes": d["load"].get("codes"),
              "latency_ms": d["load"].get("latency_ms")} for d in out])
    if b and "failed" in b:
        R.check("2c.31", "no request of the load failed in any phase", all(d["load"].get("failed") == 0 and list(d["load"].get("codes", {})) == ["200"] for d in out),
                {"failed": [d["load"].get("failed") for d in out], "codes": [d["load"].get("codes") for d in out]})
    time.sleep(5)
    totals = each(D, lambda d: d.block_total())
    R.check("2c.40", "at the end every gateway counts the same number of running blocks", all(t == totals[0] and t is not None for t in totals),
            {"blocks_counted_per_gateway": totals})


main()

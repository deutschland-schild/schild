#!/usr/bin/env python3
"""c15: a block that a scenario set ends by itself on every gateway, and a repeat gets the longer block. TEST ONLY.

    c15.py [source] [clients]    source: the scenario whose blocked clients are used (default c12), clients: how many (default 6)

Takes clients that an earlier scenario left blocked (the rows of results/<source>.json), those whose block ends
next. For each, load-1 asks every gateway for the address every 2 ms from 4 s before the end the gateways list
(`until`) and notes the first 200. The end is compared on the clock of load-1, which chrony keeps as it keeps the
clocks of the gateways. Then every one of these clients crosses the threshold of the same scenario again, spread
over the gateways: the guide says the second block lasts 1 hour.
"""
import calendar
import json
import os
import sys
import threading
import time

from lib import GATEWAYS, HOME, Results, Watch, dashboards, now, summary
from scn import FIRST_BLOCK_S, KINDS, N, NAMES, SECOND_BLOCK_S, block_rows, bound, last, listed, run, same_everywhere, statuses

SOURCE = sys.argv[1] if len(sys.argv) > 1 else "c12"
COUNT = int(sys.argv[2]) if len(sys.argv) > 2 else 6
R = Results("c15" if SOURCE == "c12" else "c15-" + SOURCE)


def epoch(ts):
    return calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))


def main():
    src = json.load(open(os.path.join(HOME, "results", SOURCE + ".json")))
    rows = next(c["data"] for c in src["checks"] if c["id"].endswith(".rows"))
    D, logins = dashboards()
    lists, totals = listed(D)
    cand = []
    for r in rows:
        l = block_rows(lists, r["address"])
        if r.get("blocked") and not r.get("lift") and all(v for v in l.values()) and same_everywhere(l) and epoch(l["gw-1"]["until"]) - time.time() > 15:
            cand.append(dict(address=r["address"], scenario=r["scenario"], group=r.get("group"), listed=l, until=l["gw-1"]["until"]))
    cand.sort(key=lambda c: c["until"])
    cand = cand[:COUNT]
    R.check("15.00", "%d clients of %s are blocked on every gateway with one end (`until`) each, level 1, %d s" % (len(cand), SOURCE, FIRST_BLOCK_S),
            len(cand) > 0 and all(v["level"] == 1 and v["duration_s"] == FIRST_BLOCK_S for c in cand for v in c["listed"].values()),
            {"clients": [c["address"] for c in cand], "until": [c["until"] for c in cand], "blocks_every_gateway_counts": totals})
    off = time.time() - now()

    def wait(c):
        end = epoch(c["until"])
        d = end - 4 - time.time()
        if d > 0:
            time.sleep(d)
        w = Watch(GATEWAYS, c["address"], 200).open()
        seen = w.wait(max(1.0, end + 8 - time.time()))
        c["refused_4_s_before_the_end"] = dict(w.before)
        c["let_in_ms_after_the_end"] = {n: (round((seen[n] + off - end) * 1000, 1) if n in seen else None) for n in NAMES}

    ts = [threading.Thread(target=wait, args=(c,)) for c in cand]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    ms = [v for c in cand for v in c["let_in_ms_after_the_end"].values()]
    okv = [v for v in ms if v is not None]
    R.check("15.01", "ms from the end the gateways list (`until`, a whole second) until each of the %d gateways lets the client in again (%d times); "
            "negative: before the end" % (N, len(ms)), "number", summary(okv))
    R.check("15.02", "every gateway refused the client 4 s before the end, none let it in more than 100 ms before the end, and every gateway let it in "
            "within 1 s after it", bool(ms) and all(v is not None and -100 <= v <= 1000 for v in ms) and all(x == 403 for c in cand for x in c["refused_4_s_before_the_end"].values()),
            {"not_let_in_within_8_s": sum(1 for v in ms if v is None), "before_the_end_by_more_than_100_ms": sum(1 for v in okv if v < -100),
             "later_than_1_s": sum(1 for v in okv if v > 1000), "of": len(ms),
             "last_gateway_ms_after_the_end_per_client": [max(v for v in c["let_in_ms_after_the_end"].values() if v is not None) if any(
                 v is not None for v in c["let_in_ms_after_the_end"].values()) else None for c in cand]}, cand)
    time.sleep(2)
    lists, totals = listed(D)
    left = sum(1 for c in cand for l in lists if l and c["address"] in l)
    R.check("15.03", "2 s later no gateway lists the block of these clients", left == 0, {"still_listed": left, "blocks_every_gateway_counts": totals})

    # the repeat: the same clients cross the threshold again
    todo = [dict(kind=c["scenario"], addr=c["address"], mode="spread", start=k % N, interval={"path_probing": 0.5, "credential_stuffing": 20.0}.get(c["scenario"], 3.0),
                 limit=bound(c["scenario"], 3.0) + 4, group="repeat") for k, c in enumerate(cand)]
    rows2 = run(todo, par=2)
    lists, totals = listed(D)
    for r in rows2:
        r["listed"] = block_rows(lists, r["address"])
    blocked = [r for r in rows2 if r.get("blocked")]
    thr = KINDS[cand[0]["scenario"]]["threshold"] if cand else 0
    R.check("15.10", "the repeat: each of these clients crosses the threshold again, spread over %d gateways, and is blocked again; requests the "
            "application answered before the block, against the threshold of %d" % (N, thr), len(blocked) == len(rows2) and bool(rows2)
            and all(thr <= r["answered_by_the_application"] <= thr + 1 for r in rows2),
            {"clients": len(rows2), "blocked": len(blocked), "answered_before_the_block": [r.get("answered_by_the_application") for r in rows2],
             "ms_until_the_last_gateway_refuses": summary([v for v in last(blocked, "refused_ms_after_crossing_request") if v < 1e9])}, rows2)
    second = [r for r in blocked if same_everywhere(r["listed"]) and all(v["level"] == 2 and v["duration_s"] == SECOND_BLOCK_S for v in r["listed"].values())]
    R.check("15.11", "every gateway lists the second block of every client with level 2 and %d s (the guide: 1 hour at a repeat), the same on all" % SECOND_BLOCK_S,
            bool(blocked) and len(second) == len(blocked),
            {"blocked": len(blocked), "level_2_and_%d_s_on_every_gateway" % SECOND_BLOCK_S: len(second),
             "levels_listed": sorted(set(str(v and v.get("level")) for r in blocked for v in r["listed"].values())),
             "durations_listed": sorted(set(str(v and v.get("duration_s")) for r in blocked for v in r["listed"].values())),
             "decided_by": [next((v.get("node") for v in r["listed"].values() if v), None) for r in blocked], "example": blocked[0]["listed"]["gw-1"] if blocked else None},
            [dict(address=r["address"], listed=r["listed"]) for r in blocked if r not in second][:5])
    st = {r["address"]: statuses(r["address"]) for r in blocked}
    R.check("15.12", "every gateway refuses these clients", all(v == 403 for s in st.values() for v in s.values()), {"answers": sorted(set(v for s in st.values() for v in s.values()))})
    R.checks.append({"id": "15.rows", "what": "every client of the scenario", "verdict": "info", "data": {"ended": cand, "repeat": rows2}, "evidence": None})
    R.save()


main()

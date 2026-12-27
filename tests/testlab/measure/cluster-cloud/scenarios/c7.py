#!/usr/bin/env python3
"""c7 limits: one rate limit over eight gateways with requests dealt out in turn. Passed requests against the
bound of MVP-27 (`must`: a limit of n lets a client pass at most n plus what the nodes take in one second at
that rate). TEST ONLY.

The requests do not go through the balancer: behind it a gateway sees two visitor addresses, those of the load
clients, and a limit in mode `block` on one of them would stand in the way of every later scenario. load-1 sends
each request on a new TLS connection straight to the next gateway in turn, as round robin does, and names a
visitor address of its own in the PROXY header. So the spread is that of the balancer, the addresses are many.
"""
import random
import sys
import threading
import time

from lib import GATEWAYS, SEED, Results, address, dashboards, each, get, now, summary

R = Results("c7")
N = len(GATEWAYS)
LIMIT = 60
RATES = [10, 50, 200]
CLIENTS = int(sys.argv[1]) if len(sys.argv) > 1 else 5
REQUESTS = 300
ROUTE = "/self/limit"


def trial(a, rate, start):
    codes, lock = [None] * REQUESTS, threading.Lock()
    t0 = now()

    def work(wk):
        for i in range(wk, REQUESTS, 24):
            d = t0 + i / float(rate) - now()
            if d > 0:
                time.sleep(d)
            codes[i] = get(GATEWAYS[(start + i) % N]["ip"], ROUTE, claim=a)

    ts = [threading.Thread(target=work, args=(wk,)) for wk in range(24)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    took = now() - t0
    passed = sum(1 for c in codes if c == 200)
    return {"address": a, "passed": passed, "codes": {str(c): codes.count(c) for c in set(codes)}, "requests_per_s_made": round(REQUESTS / took, 1),
            "first_not_200_at_request": next((i + 1 for i, c in enumerate(codes) if c != 200), None)}


def main():
    rng = random.Random(SEED)
    D, logins = dashboards()
    st, js = D[0].call("POST", "/behaviour/rate-limits", {"route": ROUTE, "methods": ["GET"], "limit": LIMIT, "window_s": 86400, "burst": LIMIT,
                                                         "mode": "block", "label": "MVP-39 measurement"})
    lid = js.get("id") if isinstance(js, dict) else None
    t0, seen = now(), [False] * N
    while now() - t0 < 10 and not all(seen):
        seen = each(D, lambda d: any(i.get("id") == lid for i in ((d.call("GET", "/behaviour/rate-limits")[1] or {}).get("items") or [])))
        time.sleep(0.2)
    R.check("7.01", "a rate limit made on gw-1 (GET %s, %d per 24 h, burst %d, mode block: it refills one request in 24 minutes, so the count is "
            "the total) is listed on every gateway" % (ROUTE, LIMIT, LIMIT), st in (200, 201) and all(seen),
            {"status": st, "listed": seen, "after_s": round(now() - t0, 1), "answer": js if st not in (200, 201) else None})
    if not lid:
        return
    k = 0
    for rate in RATES:
        rows = []
        for c in range(CLIENTS):
            rows.append(trial(address(70000 + k), rate, rng.randrange(N)))
            k += 1
        passed = [r["passed"] for r in rows]
        bound = LIMIT + rate
        R.check("7.%02d" % (10 + RATES.index(rate)), "%d clients, each %d requests at %d a second, dealt out in turn over %d gateways on new "
                "connections: passed requests per client, against the limit of %d and the bound of %d (the limit plus one second at that rate)"
                % (CLIENTS, REQUESTS, rate, N, LIMIT, bound), all(LIMIT <= p <= bound for p in passed),
                {"passed": passed, "limit": LIMIT, "bound": bound, "requests_per_s_made": [r["requests_per_s_made"] for r in rows],
                 "codes": [r["codes"] for r in rows], "first_not_200_at_request": [r["first_not_200_at_request"] for r in rows]}, rows)
    st = D[0].call("DELETE", "/behaviour/rate-limits/%s" % lid)[0]
    blocks = [len([b for b in (d.blocks() or []) if b and b.startswith("198.19.")]) for d in D]
    R.check("7.90", "the limit is removed again; blocks the limit set on the test clients, as every gateway lists them", "info",
            {"delete_status": st, "blocks_of_the_test_clients_per_gateway": blocks})


main()

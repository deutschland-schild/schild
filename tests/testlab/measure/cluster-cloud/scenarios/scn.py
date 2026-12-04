"""Blocks that a scenario of schild sets itself, across the cluster (MVP-39 run 2, c11 to c17). TEST ONLY.

A test client is a visitor address of 198.18.0.0/15 named in a PROXY header. Its requests are harmless and go to
the lab's own website: a sign-in at /login that the lab application answers with 401, or a page under /missing/
that it answers with 404. No attack payload, no scanner path, nothing that matches a WAF rule.

Each request goes on a new TLS connection straight to a gateway. "spread": to the next gateway in turn, as the
round robin of a balancer deals out connections, so each gateway sees at most its share. "one": every request to
the same gateway, the baseline.

While a client sends, load-1 asks every gateway for the client's address on kept connections (GET /self/w every
2 ms for 2.5 s after each request). The first 403 of each gateway is the moment that gateway refuses the client.
All times are on the clock of load-1.
"""
import math
import random
import re
import threading
import time

from lib import GATEWAYS, SEED, Conn, Watch, address, each, now, summary

N = len(GATEWAYS)
NAMES = [g["name"] for g in GATEWAYS]

# The thresholds of the operator guide (docs/gateway/01-funktionen.md, "Szenarien und Limits").
KINDS = {
    "login_bruteforce": {"threshold": 5, "window_s": 60, "guide": "Passwort-Raten: 5 failed sign-ins in 1 minute"},
    "credential_stuffing": {"threshold": 10, "window_s": 600, "guide": "Ausprobieren von Zugangsdaten: 10 different user names in 10 minutes"},
    "path_probing": {"threshold": 20, "window_s": 60, "guide": "Suche nach Schwachstellen: 20 different paths with 404 in 1 minute"},
}
FIRST_BLOCK_S = 900     # the guide: the first block lasts 15 minutes
SECOND_BLOCK_S = 3600   # a repeat: 1 hour


def send(kind, gw, addr, i, tag):
    """Request number i (from 0) of a client; answers the status (0: the request failed)."""
    c = Conn(gw["ip"], claim=addr, timeout=6.0)
    try:
        if kind == "login_bruteforce":       # the same user name every time
            return c.request("POST", "/login", "username=%s&password=wrong-on-purpose" % tag, close=True)
        if kind == "credential_stuffing":    # another user name every time
            return c.request("POST", "/login", "username=%s-%02d&password=wrong-on-purpose" % (tag, i), close=True)
        return c.request("GET", "/missing/%s/page-%03d" % (tag, i), close=True)
    finally:
        c.close()


def bound(kind, interval):
    """Requests a client may get answered before it is blocked: the threshold plus what it sends in one second
    (MVP-27 `must`: counts travel once a second), at least one request."""
    return KINDS[kind]["threshold"] + max(1, int(math.ceil(1.0 / interval)))


def trial(kind, addr, mode, start, interval, limit, watch_from=0, window=2.5, group="", **_):
    """One client: up to `limit` requests, one every `interval` seconds, until a gateway refuses it."""
    tag = "u" + addr.replace(".", "-")
    order = [(start + i) % N if mode == "spread" else start for i in range(limit)]
    rows, w = [], None
    t0 = now() + 0.5
    for i in range(limit):
        due = t0 + i * interval
        if i >= watch_from:
            d = due - 0.4 - now()
            if d > 0:
                time.sleep(d)
            if w is None:
                w = Watch(GATEWAYS, addr, 403, bursts=True).open()
            w.burst(0.4 + window)        # the kept connections are warm before the request
        d = due - now()
        if d > 0:
            time.sleep(d)
        if w is not None and w.seen():   # a gateway refuses the client: it is blocked, it sends no more
            break
        ts = now()
        st = send(kind, GATEWAYS[order[i]], addr, i, tag)
        td = now()
        rows.append({"n": i + 1, "gateway": NAMES[order[i]], "status": st, "sent": ts, "answered": td})
        if w is not None:
            w.burst(window)
        if st == 403:
            break
    first = w.wait(window + 0.5) if w is not None else {}
    out = {"address": addr, "scenario": kind, "mode": mode, "group": group, "interval_s": interval, "first_gateway": NAMES[start],
           "requests_sent": len(rows), "statuses": [r["status"] for r in rows], "gateways": [r["gateway"] for r in rows],
           "sent_at_s": [round(r["sent"] - rows[0]["sent"], 3) for r in rows],
           "let_in_before": dict(w.before) if w is not None else {},
           "blocked": bool(first) or any(r["status"] == 403 for r in rows),
           "answered_by_the_application": sum(1 for r in rows if r["status"] in (401, 404))}
    if first:
        t_first = min(first.values())
        before = [r for r in rows if r["sent"] <= t_first]
        trig = before[-1] if before else rows[0]
        out.update({"refused_first_by": min(first, key=first.get), "crossing_request": trig["n"], "crossing_request_on": trig["gateway"],
                    "crossing_request_took_ms": round((trig["answered"] - trig["sent"]) * 1000, 1),
                    "refused_ms_after_crossing_request": {n: (round((first[n] - trig["sent"]) * 1000, 1) if n in first else None) for n in NAMES},
                    "refused_ms_after_first_refusal": {n: (round((first[n] - t_first) * 1000, 1) if n in first else None) for n in NAMES}})
    return out


def run(specs, par=2):
    """Runs the trials, at most `par` at a time; a spec may name `delay`, seconds after the start of the run."""
    out, sem, t0 = [None] * len(specs), threading.Semaphore(par), now()

    def work(k):
        d = t0 + specs[k].get("delay", 0) - now()
        if d > 0:
            time.sleep(d)
        with sem:
            try:
                out[k] = trial(**specs[k])
            except Exception as e:           # a trial that broke is a row that says so
                out[k] = {"address": specs[k]["addr"], "group": specs[k].get("group", ""), "mode": specs[k]["mode"], "error": repr(e), "blocked": False}
            r = out[k]
            print("  %-10s %-7s %-15s sent %s blocked %s crossing %s last-refusal-ms %s" % (
                r.get("group"), r.get("mode"), r.get("address"), r.get("requests_sent"), r.get("blocked"), r.get("crossing_request"),
                max((v for v in (r.get("refused_ms_after_crossing_request") or {}).values() if v is not None), default=None)), flush=True)

    ts = [threading.Thread(target=work, args=(k,)) for k in range(len(specs))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


# ---------------------------------------------------------------------------------------------------------------
# what a gateway shows


def call(d, method, path, body=None):
    """A call of the dashboard API; a gateway that was restarted asks for the login again."""
    st, js = d.call(method, path, body)
    if st in (401, 403):
        d.login()
        st, js = d.call(method, path, body)
    return st, js


BLOCK_FIELDS = ("source", "scenario", "since", "until", "duration_s", "level", "net_class", "incident", "kept", "node", "node_self", "firewall")


def listed(D):
    """GET /blocks of every gateway: [{address: item}], and the totals."""
    def one(d):
        st, js = call(d, "GET", "/blocks")
        if st != 200 or not isinstance(js, dict):
            return None, None
        return {b.get("client"): b for b in js.get("items", [])}, js.get("total")
    got = each(D, one)
    return [g[0] for g in got], [g[1] for g in got]


def block_rows(lists, addr):
    """What every gateway lists for one address."""
    return {NAMES[k]: (None if not l or addr not in l else {f: l[addr].get(f) for f in BLOCK_FIELDS if f in l[addr]}) for k, l in enumerate(lists)}


def same_everywhere(rows, fields=("incident", "scenario", "source", "node", "level", "duration_s", "until")):
    """Every gateway lists the block, and with the same values."""
    vals = list(rows.values())
    return all(v is not None for v in vals) and all(len(set(str(v.get(f)) for v in vals)) == 1 for f in fields)


def page(addr, incident=None):
    """What a blocked client gets from every gateway."""
    def one(g):
        c = Conn(g["ip"], claim=addr, timeout=6.0)
        st = c.request("GET", "/", close=True)
        body = c.body.decode("utf-8", "replace")
        head = c.head.decode("latin-1", "replace")
        h = lambda name: (re.search(r"(?im)^%s: *(.*?)\r?$" % name, head) or [None, None])[1]
        title = re.search(r"(?is)<title>(.*?)</title>", body)
        return {"status": st, "content_type": h("content-type"), "retry_after": h("retry-after"), "cache_control": h("cache-control"),
                "title": title.group(1).strip() if title else None, "says_kurze_pause": "Kurze Pause" in body,
                "names_the_incident": bool(incident) and incident in body, "bytes": len(c.body)}
    return dict(zip(NAMES, each(GATEWAYS, one)))


def statuses(addr, path="/self/w"):
    """One request of the address to every gateway: {gateway: status}."""
    def one(g):
        c = Conn(g["ip"], claim=addr, timeout=6.0)
        try:
            return c.request("GET", path, close=True)
        finally:
            c.close()
    return dict(zip(NAMES, each(GATEWAYS, one)))


def hits(D, addr):
    """The hits of the scenarios every gateway lists for one address (GET /behaviour/hits)."""
    keep = ("scenario", "scope", "count", "threshold", "window_s", "mode", "action", "would_action", "reason", "level", "duration_s", "incident",
            "active", "released", "time", "node", "route", "preset")

    def one(d):
        st, js = call(d, "GET", "/behaviour/hits?limit=200")
        if st != 200 or not isinstance(js, dict):
            return {"status": st}
        return [{k: h[k] for k in keep if k in h} for h in js.get("items", []) if addr in str(h)]
    return dict(zip(NAMES, each(D, one)))


def lift(D, addr, incident, on):
    """Lifts the block of an incident on gateway number `on` and waits until every gateway lets the client in."""
    w = Watch(GATEWAYS, addr, 200).open()
    t0 = now()
    st, js = D[on].unblock(incident)
    tries = 1
    while st != 200 and now() - t0 < 5:
        time.sleep(0.02)
        st, js = D[on].unblock(incident)
        tries += 1
    t1 = now()
    seen = w.wait(10.0)
    return {"address": addr, "incident": incident, "lifted_on": NAMES[on], "status": st, "tries": tries, "call_ms": round((t1 - t0) * 1000, 1),
            "refused_before": dict(w.before), "let_in_ms": {n: (round((seen[n] - t0) * 1000, 1) if n in seen else None) for n in NAMES}}


def learning(D):
    """`learning_until` and `installed_at` of GET /behaviour/settings on every gateway, and the modes of the scenarios."""
    def one(d):
        st, js = call(d, "GET", "/behaviour/settings")
        if st != 200 or not isinstance(js, dict):
            return {"status": st}
        return {"installed_at": js.get("installed_at"), "learning_until": js.get("learning_until"), "block_steps_s": js.get("block_steps_s"),
                "scenarios": {s.get("id"): {"mode": s.get("mode"), "effective_mode": s.get("effective_mode"), "count": (s.get("thresholds") or {}).get("count"),
                                            "window_s": (s.get("thresholds") or {}).get("window_s"), "hits_24h": s.get("hits_24h"),
                                            "would_block_24h": s.get("would_block_24h"), "blocks_active": s.get("blocks_active")}
                              for s in js.get("scenarios", [])}}
    return dict(zip(NAMES, each(D, one)))


def members(D):
    """The members every gateway sees and their state (GET /group)."""
    def one(d):
        js = d.group()
        ms = js.get("members") or js.get("nodes") or []
        return {"state": js.get("state"), "members": len(ms), "ok": sum(1 for m in ms if m.get("state") in ("ok", "self")),
                "states": sorted(set(str(m.get("state")) for m in ms)), "config": sorted(set(str(m.get("config")) for m in ms)),
                "clock_ms": max([abs(m.get("clock_diff_ms") or 0) for m in ms] or [0])}
    return dict(zip(NAMES, each(D, one)))


def others(rows, key, skip):
    """Every value of rows[key] but that of the gateway named by rows[skip]."""
    return [v for r in rows for n, v in (r.get(key) or {}).items() if n != r.get(skip)]


def last(rows, key):
    return [max((v if v is not None else 1e9) for v in r[key].values()) for r in rows if r.get(key)]


def specs(kind, group, mode, count, interval, base, rng, limit=None, **more):
    lim = limit if limit is not None else bound(kind, interval) + 4
    return [dict(kind=kind, addr=address(base + k), mode=mode, start=rng.randrange(N), interval=interval, limit=lim, group=group, **more)
            for k in range(count)]


# ---------------------------------------------------------------------------------------------------------------
# one scenario of schild, measured: c12, c13, c14


def measure(R, prefix, kind, base, plan, par=2, stagger=0.0):
    """plan: {group: (mode, clients, interval)}; the group `under` is the control, `spread` is the one whose blocks are lifted.
    Runs every group, then reads what the gateways show, then lifts the blocks of the group `spread` on another gateway."""
    from lib import dashboards
    rng = random.Random(SEED)
    K = KINDS[kind]
    thr = K["threshold"]
    D, logins = dashboards()
    lu = learning(D)
    R.check(prefix + ".00", "a session on every gateway; the learning period of every gateway is over; the scenario is in mode block",
            all(x == 200 for x in logins) and all((v.get("learning_until") or "9") < time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) for v in lu.values())
            and all(((v.get("scenarios") or {}).get(kind) or {}).get("effective_mode") == "block" for v in lu.values()),
            {"login_status": logins, "learning_until": {n: v.get("learning_until") for n, v in lu.items()},
             "scenario": {n: (v.get("scenarios") or {}).get(kind) for n, v in lu.items()}})
    todo, k = [], 0
    for group, (mode, count, interval) in plan.items():
        more = {}
        if group == "under":
            more["limit"] = thr - 1
        if stagger:
            more["watch_from"] = thr - 4
        for s in specs(kind, group, mode, count, interval, base + 100 * k, rng, **more):
            todo.append(s)
        k += 1
    if stagger:
        order = list(range(len(todo)))
        rng.shuffle(order)
        for pos, i in enumerate(order):
            todo[i]["delay"] = pos * stagger
    rows = run(todo, par)
    by = lambda g: [r for r in rows if r.get("group") == g]
    lists, totals = listed(D)
    for r in rows:
        r["listed"] = block_rows(lists, r["address"])
        inc = set(v.get("incident") for v in r["listed"].values() if v)
        r["incidents"] = sorted(x for x in inc if x)

    # the rows first: a check that breaks below loses nothing
    R.checks.append({"id": prefix + ".rows", "what": "every client of the scenario", "verdict": "info", "data": rows, "evidence": None})
    R.save()
    n = 10
    for group, (mode, count, interval) in plan.items():
        g = by(group)
        if group == "under":
            time.sleep(3)
            st = {r["address"]: statuses(r["address"]) for r in g}
            R.check(prefix + ".90", "control: %d clients that stay one under the threshold (%d requests, one every %s s, spread over %d gateways) are "
                    "refused by no gateway and listed by none" % (count, thr - 1, interval, N),
                    all(not r["blocked"] for r in g) and all(v == 200 for s in st.values() for v in s.values())
                    and all(v is None for r in g for v in r["listed"].values()),
                    {"clients": len(g), "blocked": sum(1 for r in g if r.get("blocked")), "blocked_after_requests": [r.get("crossing_request") for r in g if r.get("blocked")],
                     "requests_sent": [r.get("requests_sent") for r in g], "statuses_of_the_requests": [sorted(set(r.get("statuses") or [])) for r in g],
                     "answer_of_every_gateway_3_s_later": [sorted(set(s.values())) for s in st.values()],
                     "listed_on_any_gateway": sum(1 for r in g for v in r["listed"].values() if v is not None)}, g)
            continue
        how = ("each request to the next of %d gateways in turn" % N) if mode == "spread" else "every request to one gateway"
        what = "%d clients, one request every %s s, %s" % (count, interval, how)
        b = bound(kind, interval)
        got = [r.get("answered_by_the_application") for r in g]
        blocked = [r for r in g if r.get("blocked")]
        R.check("%s.%d" % (prefix, n), "%s: every client is blocked (threshold %d)" % (what, thr), len(blocked) == len(g),
                {"clients": len(g), "blocked": len(blocked), "group": group}, [r for r in g if not r.get("blocked")][:5])
        R.check("%s.%d" % (prefix, n + 1), "%s: requests the application answered before the block, against the threshold of %d and the bound of %d "
                "(the threshold plus what the client sends in one second, MVP-27 must)" % (what, thr, b),
                all(x is not None and thr <= x <= b for x in got),
                {"group": group, "threshold": thr, "bound": b, "per_client": got, "summary": summary([x for x in got if x is not None]),
                 "request_after_which_the_first_gateway_refused": [r.get("crossing_request") for r in g]}, [r for r in g if not (thr <= (r.get("answered_by_the_application") or 0) <= b)][:5])
        ms = [v for r in blocked for v in (r.get("refused_ms_after_crossing_request") or {}).values()]
        R.check("%s.%d" % (prefix, n + 2), "%s: ms from the moment the crossing request is sent until each of the %d gateways refuses the client (%d times)"
                % (what, N, len(ms)), "number", dict(summary(ms), group=group))
        R.check("%s.%d" % (prefix, n + 3), "%s: ms until the last of the %d gateways refuses, per client" % (what, N), "number",
                dict(summary([v for v in last(blocked, "refused_ms_after_crossing_request") if v < 1e9]), group=group))
        oth = others(blocked, "refused_ms_after_first_refusal", "refused_first_by")
        R.check("%s.%d" % (prefix, n + 4), "%s: ms from the first refusal by any gateway until each of the other %d refuses (%d times)" % (what, N - 1, len(oth)),
                "number", dict(summary(oth), group=group))
        okv = [v for v in ms if v is not None]
        from lib import pct
        R.check("%s.%d" % (prefix, n + 5), "%s: every gateway refuses every blocked client, and within 1 s of the crossing request at p95 "
                "(MVP-27 must: a block acts on every reachable gateway within 1 s at p95)" % what,
                bool(ms) and all(v is not None for v in ms) and pct(okv, 0.95) <= 1000,
                {"group": group, "never_refused_within_the_watch": sum(1 for v in ms if v is None), "over_1_s": sum(1 for v in okv if v > 1000), "of": len(ms),
                 "p95_ms": round(pct(okv, 0.95), 1) if okv else None}, [r for r in blocked if any(v is None or v > 1000 for v in (r.get("refused_ms_after_crossing_request") or {"-": None}).values())][:5])
        same = [r for r in blocked if same_everywhere(r["listed"])]
        first = [r for r in blocked if all(v and v.get("scenario") == kind and v.get("level") == 1 and v.get("duration_s") == FIRST_BLOCK_S for v in r["listed"].values())]
        R.check("%s.%d" % (prefix, n + 6), "%s: every gateway lists the block of every blocked client with the same incident, scenario, deciding gateway, "
                "level, duration and end; the scenario is %s, level 1, %d s" % (what, kind, FIRST_BLOCK_S),
                len(same) == len(blocked) and len(first) == len(blocked) and bool(blocked),
                {"group": group, "blocked": len(blocked), "same_on_every_gateway": len(same), "scenario_level_1_and_%d_s_on_every_gateway" % FIRST_BLOCK_S: len(first),
                 "clients_with_more_than_one_incident": sum(1 for r in blocked if len(r["incidents"]) > 1),
                 "deciding_gateway_is_where_the_crossing_request_went": sum(1 for r in blocked if all(v and v.get("node") == r.get("crossing_request_on") for v in r["listed"].values())),
                 "example": blocked[0]["listed"] if blocked else None},
                [dict(address=r["address"], listed=r["listed"]) for r in blocked if r not in same or r not in first][:5])
        n += 10

    # what a blocked client gets, and the hit behind the block
    ex = [r for r in rows if r.get("blocked") and r["incidents"]][:2]
    for i, r in enumerate(ex):
        pg = page(r["address"], r["incidents"][0])
        R.check("%s.8%d" % (prefix, i), "what a blocked client gets from every gateway: 403, the page \"Kurze Pause\", the incident number",
                all(p.get("status") == 403 and p.get("says_kurze_pause") and p.get("names_the_incident") for p in pg.values()),
                {"address": r["address"], "incident": r["incidents"][0], "per_gateway": pg})
        R.check("%s.8%d" % (prefix, i + 5), "the hit behind the block, as every gateway lists it (GET /behaviour/hits)", "info",
                {"address": r["address"], "per_gateway": hits(D, r["address"])})

    # a lift on another gateway than the one that decided
    todo = [r for r in by("spread") if r.get("blocked") and len(r["incidents"]) >= 1][:10]
    lifts = []
    for r in todo:
        node = next((v.get("node") for v in r["listed"].values() if v and v.get("node")), r.get("refused_first_by"))
        on = (NAMES.index(node) + 1 + rng.randrange(N - 1)) % N if node in NAMES else rng.randrange(N)
        x = lift(D, r["address"], r["incidents"][0], on)
        x["decided_by"] = node
        lifts.append(x)
        r["lift"] = x
    lo = [v for x in lifts for n_, v in x["let_in_ms"].items() if n_ != x["lifted_on"]]
    R.check(prefix + ".95", "%d of the blocks are lifted, each on another gateway than the one that decided it (POST /incidents/<n>/unblock): ms from the "
            "call until each of the other %d gateways lets the client in (%d times)" % (len(lifts), N - 1, len(lo)), "number",
            dict(summary(lo), lift_call_ms=summary([x["call_ms"] for x in lifts]), calls_that_needed_more_than_one_try=sum(1 for x in lifts if x["tries"] > 1)))
    R.check(prefix + ".96", "every lift answers 200 and every gateway lets the client in within 1 s",
            bool(lifts) and all(x["status"] == 200 for x in lifts) and all(v is not None and v <= 1000 for x in lifts for v in x["let_in_ms"].values()),
            {"lifts": len(lifts), "status": sorted(set(x["status"] for x in lifts)), "not_let_in_within_10_s": sum(1 for x in lifts for v in x["let_in_ms"].values() if v is None),
             "over_1_s": sum(1 for x in lifts for v in x["let_in_ms"].values() if v is not None and v > 1000)},
            [x for x in lifts if x["status"] != 200 or any(v is None or v > 1000 for v in x["let_in_ms"].values())][:5])
    time.sleep(3)
    lists2, totals2 = listed(D)
    left = sum(1 for x in lifts for l in lists2 if l and x["address"] in l)
    R.check(prefix + ".97", "3 s after the last lift no gateway lists a lifted client; the blocks that were not lifted are still listed by every gateway",
            left == 0 and len(set(totals2)) == 1, {"lifted_clients_still_listed": left, "blocks_every_gateway_counts": totals2})
    R.save()
    return rows

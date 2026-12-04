#!/usr/bin/env python3
"""c3 throughput: load in steps through the balancer until requests fail or the latency rises sharply. TEST ONLY.

Both load clients run loadgen at the same time: TLS on kept connections to the public address of the balancer,
which writes the PROXY header. The requests ask /self/..., a path the gateway answers itself behind `import schild`,
so the Python application of the lab is not in the path. Every step reads CPU and memory of every gateway before
and after. Through the balancer a gateway sees two visitor addresses, those of the load clients. The last steps go
straight to the gateways (loadgen writes the PROXY header and names 200 visitor addresses), to tell the balancer
from the gateways.

Distribution: every step reads, on every gateway, the requests it counted itself (GET /overview of its dashboard
API, before and after) and, in the middle of the step, the established connections on its website port. The
balancer hands out TCP connections in turn (round robin) and loadgen keeps its connections, so the requests
follow the connections. One step runs with few connections (FEW per load client), where an uneven spread
shows first.
"""
import sys
import time

from lib import (APP, GATEWAYS, LOADS, Results, LoadRun, dashboards, diff, each, load_sum, loadgen_cmd, open_connections, served, spread, ssh,
                 usage, usage_diff)

SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 20
RATES = [int(x) for x in sys.argv[2].split(",")] if len(sys.argv) > 2 else [1000, 2000, 4000, 8000, 12000, 16000, 24000, 32000, 0]
STRAIGHT = [int(x) for x in sys.argv[3].split(",")] if len(sys.argv) > 3 else [8000, 16000, 0]
CONNS = int(sys.argv[4]) if len(sys.argv) > 4 else 128      # per load client through the balancer
FEW = 16                                                    # the step with few connections
# A fifth argument names a further run (c3b, c3c: the top steps again with more connections); it leaves the steps
# with few connections out and writes results of its own.
EXTRA = sys.argv[5] if len(sys.argv) > 5 else ""
R = Results(EXTRA or "c3")
D = []


def step(cid, rate, straight, conns):
    idle = open_connections()
    u0 = each(GATEWAYS, usage)
    s0 = served(D)
    per_client = rate / float(len(LOADS))
    cmd = loadgen_cmd(SECONDS, per_client, conns, cid.replace(".", "x"), straight=straight)
    run = LoadRun(cmd)
    time.sleep(SECONDS / 2.0)
    open_mid = open_connections()
    rs = run.result()
    time.sleep(1.5)
    s1 = served(D)
    u1 = each(GATEWAYS, usage)
    d = load_sum(rs)
    gw = {g["name"]: usage_diff(a, b) for g, a, b in zip(GATEWAYS, u0, u1)}
    d.update({"asked_requests_per_s": rate or "as fast as the answers come", "path": "straight to the gateways" if straight else "through the balancer",
              "connections": conns * len(LOADS) * (len(GATEWAYS) if straight else 1), "check": cid,
              "schild_cores_per_gateway": [v.get("schild_cores") for v in gw.values()],
              "server_busy_share_per_gateway": [v.get("server_busy_share") for v in gw.values()],
              "server_steal_share_per_gateway": [v.get("server_steal_share") for v in gw.values()],
              "rss_mib_per_gateway": [v.get("rss_mib") for v in gw.values()]})
    d["requests_counted_by_each_gateway"] = spread(diff(s0, s1))
    d["open_connections_in_the_middle"] = spread(diff(idle, open_mid))
    d["open_connections_before_the_step"] = idle
    if straight and all("answered_per_target" in r for r in rs):
        d["answered_per_gateway"] = [sum(r["answered_per_target"].get(g["ip"], 0) for r in rs) for g in GATEWAYS]
    what = "%d s at %s requests a second %s (%d kept TLS connections, %s)" % (
        SECONDS, rate or "as many as the answers allow", d["path"], d["connections"],
        "200 visitor addresses" if straight else "%d visitor addresses" % len(LOADS))
    R.check(cid, what, "number", d)
    return d


def main():
    global D
    D, logins = dashboards()
    u = each(GATEWAYS, usage)
    R.check("3.00", "the machines: cores and memory of every gateway and of the load clients", "info",
            {"gateway_cores": [x.get("cores") for x in u], "gateway_mem_mib": [x.get("mem_total_mib") for x in u],
             "gateway_rss_mib_before": [x.get("rss_mib") for x in u],
             "load_clients": [ssh(c["ip"], "nproc; awk '/MemTotal/{print int($2/1024)}' /proc/meminfo")[1].split() for c in LOADS],
             "application_server": ssh(APP["ip"], "nproc; awk '/MemTotal/{print int($2/1024)}' /proc/meminfo")[1].split()})
    blocks0 = each(D, lambda d: d.block_total())
    rows = []
    for k, rate in enumerate(RATES):
        rows.append(step("3.%02d" % (10 + k), rate, False, CONNS))
        time.sleep(2)
    for k, rate in enumerate([] if EXTRA else [4000, 4000, 4000]):          # few connections, three times: each time the balancer deals anew
        rows.append(step("3.%02d" % (30 + k), rate, False, FEW))
        time.sleep(2)
    for k, rate in enumerate(STRAIGHT):
        rows.append(step("3.%02d" % (40 + k), rate, True, max(1, CONNS // len(GATEWAYS))))
        time.sleep(2)
    table = [{"path": d.get("path"), "asked": d.get("asked_requests_per_s"), "made": d.get("requests_per_s"), "failed": d.get("failed"),
              "codes": d.get("codes"), "p50": d.get("latency_ms", {}).get("p50"), "p95": d.get("latency_ms", {}).get("p95"),
              "p99": d.get("latency_ms", {}).get("p99"), "max": d.get("latency_ms", {}).get("max"),
              "schild_cores_max": max([x for x in d.get("schild_cores_per_gateway", []) if x is not None] or [None]),
              "server_busy_max": max([x for x in d.get("server_busy_share_per_gateway", []) if x is not None] or [None]),
              "client_cpu_share_max": max(d.get("client_cpu_share", [None]))} for d in rows]
    R.check("3.60", "all steps", "number", table)
    dist = [{"check": d.get("check"), "path": d.get("path"), "connections": d.get("connections"), "made": d.get("requests_per_s"),
             "requests_share_percent": d["requests_counted_by_each_gateway"].get("share_percent"),
             "requests_max_by_min": d["requests_counted_by_each_gateway"].get("max_by_min"),
             "requests_counted_by_the_gateways": d["requests_counted_by_each_gateway"].get("total"), "requests_sent_by_the_clients": d.get("sent"),
             "connections_per_gateway": d["open_connections_in_the_middle"].get("per_gateway"),
             "connections_max_by_min": d["open_connections_in_the_middle"].get("max_by_min")} for d in rows]
    R.check("3.65", "distribution over the gateways, all steps: share of the requests each gateway counted, and its open connections", "number", dist)
    not200 = [t for t in table if t["failed"] or list((t["codes"] or {}).keys()) != ["200"]]
    R.check("3.61", "steps in which a request failed or was answered otherwise than 200", "info", not200)
    blocks1 = each(D, lambda d: d.block_total())
    G = [d.group() for d in D]
    R.check("3.62", "after the load every gateway is active in the group, and the load set no block (the load clients are two visitor addresses "
            "with thousands of requests a second each)", all(g.get("state") == "active" for g in G) and blocks0 == blocks1,
            {"states": [g.get("state") for g in G], "blocks_counted_before": blocks0, "blocks_counted_after": blocks1})


main()

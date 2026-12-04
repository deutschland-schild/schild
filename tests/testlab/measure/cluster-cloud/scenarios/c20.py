#!/usr/bin/env python3
"""c20 scaling: the same measurement on a cluster of N gateways, for the curve over N = 2, 4, 8, 16. TEST ONLY.

    c20.py <N> [off] [loads=<K>] [straight]

N has to be the number of gateways of the lab (`../run.sh up` with SCHILD_LAB_GATEWAYS=N, then `run.sh deploy`).
The results go to results/c20-n<N>.json. Each flag adds its name to the file name.
  off        the scenario expects `cluster.enabled: false` on every gateway (cluster.py off) and runs the steps
             that need no cluster: idle, fixed load and maximum, straight
  loads=<K>  only the first K load clients send. A control: does the number of load clients change the result?
  straight   only the fixed load and the maximum straight to the gateways
  idle       only the idle reading

What it measures, in this order:
  20.0x  the lab: every gateway serves the website, package, cores, memory, and `schild cluster status` on every
         gateway lists N members, all ok
  20.06  waits until the gateways are quiet (after `up` added gateways, the new ones fetch what the old ones hold)
  20.10  idle: schild cores of every gateway over 60 s without load
  20.20  a fixed load straight to the gateways: 2 000 requests a second per gateway, 30 s
  20.30  maximum straight, no rate limit, 30 s, three times (20.30 to 20.32) and their median (20.39)
  20.40  the fixed load through the balancer
  20.41  no rate limit through the balancer
  20.50  20 blocks set through the dashboard API on changing gateways: ms until all the others refuse
  20.60  memory of the schild process on every gateway after the load
  20.05, 20.61  machine speed before and after: a CPU benchmark on every gateway at once, without schild in the path

The load: every load client runs loadgen at the same time. All of them together hold 32 kept TLS connections per
gateway, at every size. Straight: loadgen writes the PROXY header and names 200 visitor addresses. Through the
balancer: the balancer writes the header and a gateway sees one address per load client. The requests ask
/self/..., a path the gateway answers itself. Seed 39.
"""
import os
import re
import sys
import time

from lib import (GATEWAYS, HOME, LAB, LOADS, SEED, Results, LoadRun, Watch, address, dashboards, diff, each, get, load_sum, loadgen_cmd, now,
                 open_connections, served, spread, ssh, summary, usage, usage_diff)

N = int(sys.argv[1]) if len(sys.argv) > 1 else 0
FLAGS = sys.argv[2:]
OFF = "off" in FLAGS
STRAIGHT_ONLY = "straight" in FLAGS
USE = [int(f[6:]) for f in FLAGS if f.startswith("loads=")]
if N != len(GATEWAYS):
    raise SystemExit("c20: the lab has %d gateways, the argument says %d; call run.sh deploy after `up`" % (len(GATEWAYS), N))
if USE:
    LOADS = LOADS[:USE[0]]
SECONDS = 30
IDLE_SECONDS = 60
PER_GATEWAY_RATE = 2000
PER_GATEWAY_CONNS = 32          # from all load clients together
REPEATS = 3
BLOCKS = 20
R = Results("c20-n%d%s%s%s%s" % (N, "-off" if OFF else "", "-loads%d" % USE[0] if USE else "", "-straight" if STRAIGHT_ONLY else "",
                                 "-idle" if "idle" in FLAGS else ""))
D = []


def median(v):
    v = sorted(x for x in v if x is not None)
    return v[len(v) // 2] if v else None


def net(g):
    """Bytes the server received and sent on all its interfaces but loopback, since its start."""
    rc, out = ssh(g["ip"], "sed 's/^ *//' /proc/net/dev | awk -F'[: ]+' 'NR>2 && $1!=\"lo\"{rx+=$2; tx+=$10} END{printf \"%.0f %.0f\\n\", rx, tx}'")
    try:
        rx, tx = out.split()
        return int(rx), int(tx)
    except ValueError:
        return None


def net_rate(a, b, seconds):
    """Megabit a second received and sent between two readings."""
    if a is None or b is None:
        return None
    return [round((b[0] - a[0]) * 8 / seconds / 1e6, 2), round((b[1] - a[1]) * 8 / seconds / 1e6, 2)]


def speed(cid, when):
    """What the machines give at this moment, without schild in the path: SHA-256 over blocks of 16 KiB in 4
    processes for 3 s on every gateway at once (`openssl speed`), in MB a second. The servers have shared vCPUs,
    so one of them can be slower than the others for as long as its host is busy."""
    def one(g):
        out = ssh(g["ip"], "openssl speed -multi 4 -seconds 3 sha256 2>/dev/null | tail -1", 60)[1].split()
        try:
            return round(float(out[-1].rstrip("k")) / 1000.0)
        except (ValueError, IndexError):
            return None
    v = each(GATEWAYS, one)
    ok = [x for x in v if x]
    R.check(cid, "machine speed %s: SHA-256 in 4 processes for 3 s on every gateway at once, MB a second; `relative` is each "
            "against the fastest" % when, "number",
            {"gateways": N, "mb_per_s_per_gateway": v, "min": min(ok or [None]), "max": max(ok or [None]),
             "relative": [round(x / float(max(ok)), 2) if x else None for x in v], "sum_relative": round(sum(ok) / float(max(ok)), 2) if ok else None})
    time.sleep(2)
    return v


def step(cid, rate, straight):
    """One load step. rate is the sum over the cluster; 0: no limit."""
    lc = len(LOADS)
    # loadgen counts connections per target. Straight a target is a gateway, through the balancer there is one target.
    # What does not divide by the number of load clients goes to the first ones.
    want = PER_GATEWAY_CONNS if straight else PER_GATEWAY_CONNS * N
    conns = [want // lc + (1 if k < want % lc else 0) for k in range(lc)]
    total = sum(conns) * (N if straight else 1)
    idle = open_connections()
    s0 = served(D)
    u0 = each(GATEWAYS, usage)
    n0 = each(GATEWAYS, net)
    t0 = now()
    runs = [LoadRun(loadgen_cmd(SECONDS, rate / float(lc), conns[k], cid.replace(".", "x"), straight=straight), [LOADS[k]]) for k in range(lc)]
    time.sleep(SECONDS / 2.0)
    open_mid = open_connections()
    rs = [r for run in runs for r in run.result()]
    wall = now() - t0
    n1 = each(GATEWAYS, net)
    u1 = each(GATEWAYS, usage)
    time.sleep(1.5)
    s1 = served(D)
    d = load_sum(rs)
    if "error" in d:
        R.check(cid, "the load step did not run", "fail", d)
        return d
    gw = [usage_diff(a, b) for a, b in zip(u0, u1)]
    d.update({"gateways": N, "load_clients": lc, "connections_per_load_client": conns, "asked_requests_per_s": rate or "as fast as the answers come",
              "path": "straight to the gateways" if straight else "through the balancer", "connections": total, "check": cid,
              "requests_per_s_per_gateway": round(d["requests_per_s"] / N, 1),
              "requests_per_s_per_load_client": [round(r.get("requests_per_s", 0), 1) for r in rs],
              "schild_cores_per_gateway": [v.get("schild_cores") for v in gw],
              "server_busy_share_per_gateway": [v.get("server_busy_share") for v in gw],
              "server_steal_share_per_gateway": [v.get("server_steal_share") for v in gw],
              "rss_mib_per_gateway": [v.get("rss_mib") for v in gw],
              "network_mbit_per_s_in_out_per_gateway": [net_rate(a, b, wall) for a, b in zip(n0, n1)],
              "requests_counted_by_each_gateway": spread(diff(s0, s1)),
              "open_connections_in_the_middle": spread(diff(idle, open_mid))})
    if straight and all("answered_per_target" in r for r in rs):
        d["answered_per_gateway"] = [sum(r["answered_per_target"].get(g["ip"], 0) for r in rs) for g in GATEWAYS]
    what = "%d gateways, %d s at %s requests a second %s (%d kept TLS connections)" % (
        N, SECONDS, rate or "as many as the answers allow", d["path"], total)
    R.check(cid, what, "number", d)
    return d


def lab():
    # A gateway serves the website once it holds the certificate; after a start that can take a minute.
    end, web = now() + 180, []
    while now() < end:
        web = each(GATEWAYS, lambda g: get(g["ip"], "/self/ready", claim=address(1)))
        if all(x == 200 for x in web):
            break
        time.sleep(5)
    if not all(x == 200 for x in web):
        R.check("20.04", "every gateway answers 200 on its website port (TLS, PROXY header)", False, {"status": web})
        raise SystemExit("c20: not every gateway serves the website")
    ver = each(GATEWAYS, lambda g: ssh(g["ip"], "dpkg-query -W -f '${Version}' schild; echo; sha256sum /usr/bin/schild | cut -d' ' -f1; hostname; nproc; "
                                              "awk '/MemTotal/{print int($2/1024)}' /proc/meminfo; grep -m1 'model name' /proc/cpuinfo | md5sum | cut -c1-8")[1].strip().splitlines())
    R.check("20.00", "the lab: gateways, load clients, balancer type, package; per gateway the version, the SHA-256 of /usr/bin/schild, "
            "host name, cores, memory in MiB, and the first 8 hex digits of a hash of the CPU model (results name no model; equal hashes: the same model)", "info",
            {"gateways": N, "load_clients": len(LOADS), "balancer": LAB["balancer_type"], "schild": LAB["schild_version"],
             "cluster": "off" if OFF else "on", "per_gateway": {g["name"]: v for g, v in zip(GATEWAYS, ver)},
             "load_client_cores_and_mib": [ssh(c["ip"], "nproc; awk '/MemTotal/{print int($2/1024)}' /proc/meminfo")[1].split() for c in LOADS]})
    R.check("20.01", "every gateway runs the same binary", len(set(tuple(v[:2]) for v in ver)) == 1 and all(len(v) >= 2 for v in ver),
            {"versions": sorted(set(v[0] for v in ver if v))})
    st = each(GATEWAYS, lambda g: ssh(g["ip"], "schild cluster status")[1])
    if OFF:
        R.check("20.02", "`schild cluster status` on every gateway, with cluster.enabled: false", "info", {"status_of_gw_1": st[0].splitlines()[:12]})
    else:
        names = [v[2] if len(v) > 2 else "?" for v in ver]
        # one line per member: its host name and its state
        rows = [[ln for ln in s.splitlines() if re.search(r"\bgw-\d+\b", ln)] for s in st]
        listed = [sorted(set(m for ln in r for m in re.findall(r"\bgw-\d+\b", ln))) for r in rows]
        not_ok = [[ln.strip() for ln in r if not re.search(r"\b(ok|this node)\b", ln)] for r in rows]
        want = sorted(set(names))
        R.check("20.02", "`schild cluster status` on every gateway lists exactly %d members by host name, all ok" % N,
                all(x == want for x in listed) and len(want) == N and not any(not_ok),
                {"members_listed_per_gateway": [len(x) for x in listed], "lines_not_ok": [x for x in not_ok if x][:4],
                 "status_of_gw_1": st[0].splitlines()[:30]}, st)
    global D
    D, logins = dashboards()
    G = [d.group() for d in D]
    if OFF:
        R.check("20.03", "the dashboard of every gateway takes the login; GET /group with the cluster off", all(x == 200 for x in logins),
                {"login_status": logins, "mode": [g.get("mode") for g in G]})
    else:
        R.check("20.03", "GET /group on every gateway: a group, active, %d members" % N,
                all(x == 200 for x in logins) and all(g.get("mode") == "group" and g.get("state") == "active" and len(g.get("members", [])) == N for g in G),
                {"login_status": logins, "state": sorted(set(str(g.get("state")) for g in G)), "members": [len(g.get("members", [])) for g in G],
                 "largest_clock_skew_ms_on_gw_1": max([abs(m.get("clock_skew_ms") or 0) for m in G[0].get("members", [])] or [None])})


def settle():
    """Waits until no gateway uses more than 0.15 of a core over 10 s, for at most 5 minutes. After `up` added
    gateways, the new ones fetch what the old ones hold; that is not the idle cost of the cluster."""
    t0, rounds = now(), []
    while True:
        u0 = each(GATEWAYS, usage)
        n0 = each(GATEWAYS, net)
        time.sleep(10)
        n1 = each(GATEWAYS, net)
        u1 = each(GATEWAYS, usage)
        cores = [usage_diff(a, b).get("schild_cores") for a, b in zip(u0, u1)]
        mbit = [net_rate(a, b, 10.0) for a, b in zip(n0, n1)]
        rounds.append({"at_s": round(now() - t0), "schild_cores_max": max(x for x in cores if x is not None),
                       "mbit_per_s_in_max": max(x[0] for x in mbit if x), "mbit_per_s_out_max": max(x[1] for x in mbit if x)})
        if rounds[-1]["schild_cores_max"] <= 0.15 or now() - t0 > 300:
            break
    R.check("20.06", "before the measurement no gateway uses more than 0.15 of a core over 10 s (gateways that joined have fetched "
            "what the others hold); the rounds of 10 s it took", rounds[-1]["schild_cores_max"] <= 0.15,
            {"gateways": N, "waited_s": rounds[-1]["at_s"], "rounds": rounds})


def idle():
    u0 = each(GATEWAYS, usage)
    n0 = each(GATEWAYS, net)
    t0 = now()
    time.sleep(IDLE_SECONDS)
    wall = now() - t0
    n1 = each(GATEWAYS, net)
    u1 = each(GATEWAYS, usage)
    gw = [usage_diff(a, b) for a, b in zip(u0, u1)]
    cores = [v.get("schild_cores") for v in gw]
    # the reading has two decimals; the CPU seconds give more
    exact = [round((b["cpu_s"] - a["cpu_s"]) / (b["at"] - a["at"]), 4) if "cpu_s" in a and "cpu_s" in b else None for a, b in zip(u0, u1)]
    R.check("20.10", "idle: %d s without load, schild cores per gateway (the clock tick of the kernel is 10 ms)" % IDLE_SECONDS, "number",
            {"gateways": N, "schild_cores_per_gateway": exact, "min": min(exact), "median": median(exact), "max": max(exact),
             "mean": round(sum(exact) / len(exact), 4), "server_busy_share_per_gateway": [v.get("server_busy_share") for v in gw],
             "rss_mib_per_gateway": [v.get("rss_mib") for v in gw], "network_mbit_per_s_in_out_per_gateway": [net_rate(a, b, wall) for a, b in zip(n0, n1)],
             "rounded": cores})


def blocks():
    """BLOCKS blocks, each set on the next gateway in turn. The time runs from the moment the API call is sent to
    the first 403 of each other gateway (polled every 2 ms on kept connections), as c2a does. Every block is
    lifted again on the gateway it was set on."""
    # Every run takes addresses no run before it used on this lab: a block of an address that was blocked and
    # lifted before is answered with 200 and refused by no gateway (seen in run 3 with 0.1.0-alpha.11).
    count = os.path.join(HOME, "results", "c20-blocks.count")
    used = int(open(count).read()) if os.path.exists(count) else 0
    with open(count, "w") as f:
        f.write(str(used + BLOCKS))
    rows = []
    for i in range(BLOCKS):
        a = address(30000 + used + i)
        k = (i * 7 + SEED) % N
        w = Watch(GATEWAYS, a, 403).open()
        t0 = now()
        st, js = D[k].block(a)
        t1 = now()
        seen = w.wait(10.0)
        inc = js.get("incident") if isinstance(js, dict) else None
        st_u = D[k].unblock(inc)[0] if inc is not None else None
        rows.append({"address": a, "set_on": GATEWAYS[k]["name"], "block_status": st, "lift_status": st_u, "block_call_ms": round((t1 - t0) * 1000, 1),
                     "before": w.before, "block_ms": {g["name"]: (round((seen[g["name"]] - t0) * 1000, 1) if g["name"] in seen else None) for g in GATEWAYS}})
        time.sleep(0.3 + (i % 5) * 0.07)          # not in step with a round of the cluster
    others = [v for r in rows for n, v in r["block_ms"].items() if n != r["set_on"]]
    worst = [max(v for n, v in r["block_ms"].items() if n != r["set_on"]) for r in rows
             if all(v is not None for n, v in r["block_ms"].items() if n != r["set_on"])]       # blocks that every gateway refused
    own = [r["block_ms"][r["set_on"]] for r in rows]
    R.check("20.50", "%d blocks set through the dashboard API, each on another of %d gateways: every call answers 200 and every address was let in before"
            % (BLOCKS, N), all(r["block_status"] == 200 for r in rows) and all(v == 200 for r in rows for v in r["before"].values()),
            {"block_status": sorted(set(str(r["block_status"]) for r in rows)), "set_on": [r["set_on"] for r in rows],
             "block_call_ms": summary([r["block_call_ms"] for r in rows])}, rows[:3])
    R.check("20.51", "ms from the block call until all the other %d gateways refuse the address, per block (the last gateway)" % (N - 1), "number",
            dict(summary(worst), gateways=N))
    R.check("20.52", "ms from the block call until each of the other gateways refuses the address (%d times)" % len(others), "number",
            dict(summary(others), gateways=N))
    R.check("20.53", "ms from the block call until the gateway it was set on refuses the address", "number", summary(own))
    R.check("20.54", "every block was refused by every other gateway within 1 s (MVP-27 must: within 1 s at p95)",
            all(v is not None and v <= 1000 for v in others),
            {"not_refused_within_10_s": sum(1 for v in others if v is None), "over_1_s": sum(1 for v in others if v is not None and v > 1000), "of": len(others)},
            [r for r in rows if any(v is None or v > 1000 for v in r["block_ms"].values())][:5])
    time.sleep(3)
    left = each(D, lambda d: d.block_total())
    R.check("20.55", "3 s after the last lift no gateway counts a block", all(x == 0 for x in left), {"blocks_counted_per_gateway": left})
    R.checks.append({"id": "20.rows", "what": "every block of the scenario", "verdict": "info", "data": rows, "evidence": None})
    R.save()


def main():
    lab()
    blocks0 = each(D, lambda d: d.block_total())
    settle()
    if "idle" in FLAGS:                       # the idle reading alone
        idle()
        return
    speed("20.05", "before the load")
    if not STRAIGHT_ONLY:
        idle()
    rows = [step("20.20", PER_GATEWAY_RATE * N, True)]
    time.sleep(3)
    top = []
    for k in range(REPEATS):
        top.append(step("20.3%d" % k, 0, True))
        time.sleep(3)
    made = [d.get("requests_per_s") for d in top]
    mid = top[made.index(median(made))] if median(made) is not None else {}
    R.check("20.39", "maximum straight to %d gateways: requests a second of the %d repeats and their median; latency, CPU and the load "
            "clients are those of the median repeat" % (N, REPEATS), "number",
            {"gateways": N, "cluster": "off" if OFF else "on", "load_clients": len(LOADS), "requests_per_s_repeats": made, "requests_per_s_median": median(made),
             "requests_per_s_per_gateway": round(median(made) / N, 1) if median(made) else None,
             "failed_repeats": [d.get("failed") for d in top], "codes_repeats": [d.get("codes") for d in top],
             "latency_ms": mid.get("latency_ms"),
             "server_busy_share_per_gateway": mid.get("server_busy_share_per_gateway"),
             "server_busy_share_min_max_repeats": [[min(d.get("server_busy_share_per_gateway") or [None]), max(d.get("server_busy_share_per_gateway") or [None])] for d in top],
             "server_steal_share_max_repeats": [max(d.get("server_steal_share_per_gateway") or [None]) for d in top],
             "schild_cores_per_gateway": mid.get("schild_cores_per_gateway"),
             "client_cpu_share_repeats": [d.get("client_cpu_share") for d in top]})
    rows += top
    if not OFF and not STRAIGHT_ONLY:
        rows.append(step("20.40", PER_GATEWAY_RATE * N, False))
        time.sleep(3)
        rows.append(step("20.41", 0, False))
        time.sleep(3)
    not200 = [{"check": d.get("check"), "failed": d.get("failed"), "codes": d.get("codes")} for d in rows
              if d.get("failed") or list((d.get("codes") or {}).keys()) != ["200"]]
    R.check("20.45", "no request of a load step failed and every answer was 200", not not200, {"steps": len(rows), "sent": sum(d.get("sent", 0) for d in rows)}, not200)
    blocks1 = each(D, lambda d: d.block_total())
    R.check("20.46", "the load set no block", blocks0 == blocks1, {"blocks_counted_before": blocks0, "blocks_counted_after": blocks1})
    if not OFF and not STRAIGHT_ONLY:
        blocks()
    speed("20.61", "after the load")
    u = each(GATEWAYS, usage)
    rss = [x.get("rss_mib") for x in u]
    R.check("20.60", "memory after the load: resident memory of the schild process per gateway in MiB, and what the server has", "number",
            {"gateways": N, "rss_mib_per_gateway": rss, "min": min(rss), "median": median(rss), "max": max(rss),
             "mem_total_mib": [x.get("mem_total_mib") for x in u], "mem_available_mib": [x.get("mem_available_mib") for x in u]})


main()

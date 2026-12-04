#!/usr/bin/env python3
"""c4 failure under load: `kill -9` of one gateway, then of three at once, under steady load through the balancer.
TEST ONLY.

Both load clients send at a fixed rate on kept TLS connections through the balancer (loadgen with a timeline of
every second). A second, slow client on load-1 opens a new connection through the balancer every 25 ms and notes
whether its request was answered: a connection the balancer hands to a dead gateway fails. The killed gateways
stay down for HOLD seconds (the unit is told not to restart for that time, so the balancer is what is measured),
then they are started. On each killed gateway a loop reads the kernel's count of accepted TCP connections five
times a second: it rises faster once the balancer sends visitors again.

Distribution: the requests every gateway counted itself (GET /overview) are read before the kill and then every
5 s after the start of the killed gateways, with the established connections on the website port. loadgen keeps
its connections: the connections of a killed gateway move to the others at the kill, and nothing moves them back.
"""
import http.client
import ssl
import sys
import threading
import time

from lib import (GATEWAYS, HEALTH_PORT, SITE, Results, LoadRun, dashboards, diff, each, load_sum, loadgen_cmd, now, open_connections, served,
                 spread, ssh, ssh_popen)

R = Results("c4")
RATE = int(sys.argv[1]) if len(sys.argv) > 1 else 4000
HOLD = 25
KILL_AT, SECONDS = 15, 110
D = []
CASES = [("one gateway", [2]), ("three gateways at once", [1, 3, 5])]

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def ready(g):
    try:
        c = http.client.HTTPConnection(g["ip"], HEALTH_PORT, timeout=1)
        c.request("GET", "/readyz")
        return c.getresponse().status
    except OSError:
        return 0


def case(cid, name, victims):
    V = [GATEWAYS[i] for i in victims]
    conns_before, s_before, t_before = None, served(D), now()
    probes, stop = [], [False]

    def prober():
        i = 0
        while not stop[0]:
            t = now()
            try:
                c = http.client.HTTPSConnection(SITE, 443, timeout=3, context=ctx)
                c.request("GET", "/self/c4p/%d" % i, headers={"User-Agent": "Mozilla/5.0 (measure MVP-39)", "Connection": "close"})
                st = c.getresponse().status
                c.close()
            except Exception:
                st = 0
            probes.append((t, st, now() - t))
            i += 1
            time.sleep(max(0.0, 0.025 - (now() - t)))

    # the kernel's count of accepted connections on each victim, five times a second
    counters = [ssh_popen(g["ip"], "for i in $(seq 1 %d); do echo $(date +%%s.%%N) $(nstat -az TcpPassiveOpens | awk '/TcpPassiveOpens/{print $2}'); sleep 0.2; done"
                          % (5 * (SECONDS + 5))) for g in V]
    wall0 = time.time()
    t0 = now()
    load = LoadRun(loadgen_cmd(SECONDS, RATE / 2.0, 128, cid.replace(".", "x"), timeline=True))
    th = threading.Thread(target=prober, daemon=True)
    th.start()
    time.sleep(KILL_AT - 3)
    conns_before = open_connections()
    s_kill = served(D)
    share_before = spread(diff(s_before, s_kill))
    time.sleep(max(0.0, KILL_AT - (now() - t0)))
    # hold the restart back, then kill
    each(V, lambda g: ssh(g["ip"], "mkdir -p /run/systemd/system/schild.service.d && printf '[Service]\\nRestart=no\\n' > /run/systemd/system/schild.service.d/mvp39.conf && systemctl daemon-reload"))
    t_kill = now()
    wall_kill = time.time()
    each(V, lambda g: ssh(g["ip"], "kill -9 $(systemctl show -p MainPID --value schild)"))
    t_killed = now()
    time.sleep(HOLD)
    t_start = now()
    wall_start = time.time()
    each(V, lambda g: ssh(g["ip"], "rm -f /run/systemd/system/schild.service.d/mvp39.conf; systemctl daemon-reload; systemctl reset-failed schild; systemctl start schild"))
    t_ready = {}
    while now() - t_start < 40 and len(t_ready) < len(V):
        for g in V:
            if g["name"] not in t_ready and ready(g) == 200:
                t_ready[g["name"]] = now()
        time.sleep(0.05)
    # the share of every gateway after the start: requests counted in windows of 5 s, and the open connections
    windows, s_prev, t_prev = [], served(D), now()
    while now() - t0 < SECONDS - 7:
        time.sleep(5)
        s_now, t_now, oc = served(D), now(), open_connections()
        dd = diff(s_prev, s_now)
        sp = spread([x if x is not None and x >= 0 else None for x in dd])
        windows.append({"from_s_after_the_start": round(t_prev - t_start, 1), "to_s": round(t_now - t_start, 1),
                        "share_percent": sp.get("share_percent"), "requests": dd, "open_connections": oc,
                        "share_of_the_killed_percent": [sp["share_percent"][i] if sp.get("share_percent") else None for i in victims]})
        s_prev, t_prev = s_now, t_now
    rs = load.result()
    stop[0] = True
    th.join(5)
    d = load_sum(rs)
    # per second of the load: answers 200, other answers, failed, connections opened (both clients added)
    secs = []
    for r in rs:
        for i, row in enumerate(r.get("per_second", [])):
            while len(secs) <= i:
                secs.append([0, 0, 0, 0])
            for c in range(4):
                secs[i][c] += row[c]
    failed_secs = [i for i, s in enumerate(secs) if s[2] or s[1]]
    fp = [(round(t - t_kill, 2), st) for t, st, _ in probes if st != 200]
    after_kill = [x for x in fp if x[0] >= 0]
    last_fail_before_start = max([x[0] for x in after_kill if x[0] < t_start - t_kill] or [None])
    # back in the pool: the first second after the start in which the gateway accepts connections at the rate of the pool again
    back = {}
    for g, p in zip(V, counters):
        rows = [l.split() for l in p.communicate()[0].decode().splitlines() if len(l.split()) == 2]
        pts = [(float(a) - wall_kill, int(b)) for a, b in rows]
        before = [(t, n) for t, n in pts if t < 0]
        rate_before = (before[-1][1] - before[0][1]) / max(1e-9, before[-1][0] - before[0][0]) if len(before) > 5 else None
        down = [(t, n) for t, n in pts if 2 < t < HOLD]
        rate_down = (down[-1][1] - down[0][1]) / max(1e-9, down[-1][0] - down[0][0]) if len(down) > 5 else None
        t_back = None
        after = [(t, n) for t, n in pts if t >= wall_start - wall_kill]
        for i in range(len(after) - 5):
            r1 = (after[i + 5][1] - after[i][1]) / max(1e-9, after[i + 5][0] - after[i][0])
            if rate_before and r1 >= 0.6 * rate_before:
                t_back = after[i][0]
                break
        back[g["name"]] = {"accepted_connections_per_s_before": None if rate_before is None else round(rate_before, 1),
                           "while_down": None if rate_down is None else round(rate_down, 1),
                           "at_that_rate_again_s_after_the_start": None if t_back is None else round(t_back - (wall_start - wall_kill), 1),
                           "ready_s_after_the_start": round(t_ready[g["name"]] - t_start, 2) if g["name"] in t_ready else None}
    n_probe_down = sum(1 for t, st, _ in probes if 0 <= t - t_kill < HOLD)
    data = {"killed": [g["name"] for g in V], "load": d, "kill_at_s": round(t_kill - t0, 1), "kill_took_s": round(t_killed - t_kill, 2),
            "started_again_s_after_the_kill": round(t_start - t_kill, 1),
            "load_failed_requests": d.get("failed"), "load_sent": d.get("sent"),
            "seconds_of_the_load_with_a_failed_or_other_answer": failed_secs,
            "load_per_second_around_the_kill": {"columns": ["answers_200", "answers_other", "failed", "connections_opened"],
                                                "from_second": max(0, int(t_kill - t0) - 3), "rows": secs[max(0, int(t_kill - t0) - 3):int(t_kill - t0) + 15],
                                                "from_second_at_start": int(t_start - t0) - 2, "rows_at_start": secs[int(t_start - t0) - 2:int(t_start - t0) + 12]},
            "new_connections_asked": len(probes), "new_connections_failed": len(fp), "failed_before_the_kill": len(fp) - len(after_kill),
            "new_connections_while_down": n_probe_down,
            "first_failed_new_connection_s_after_the_kill": after_kill[0][0] if after_kill else None,
            "last_failed_new_connection_s_after_the_kill": last_fail_before_start,
            "failed_new_connections_after_the_start": [x for x in after_kill if x[0] >= t_start - t_kill][:20],
            "failed_new_connections": after_kill[:60], "gateways": back,
            "distribution": {"before_the_kill": {"share_percent": share_before.get("share_percent"), "max_by_min": share_before.get("max_by_min"),
                                                 "open_connections": conns_before},
                             "fair_share_percent": round(100.0 / len(GATEWAYS), 1), "after_the_start_in_windows_of_5_s": windows}}
    R.check(cid, "%s killed with SIGKILL under %d requests a second through the balancer, down for %d s, then started: failed requests, how long "
            "the balancer hands connections to a dead gateway, and when the gateway is back" % (name, RATE, HOLD), "number", data)
    R.check(cid + "b", "%s: no request on a kept connection to a gateway that stayed up failed (failures only in the seconds after the kill)" % name,
            all(int(t_kill - t0) <= s <= int(t_kill - t0) + 12 for s in failed_secs), {"seconds_with_failures": failed_secs, "kill_in_second": int(t_kill - t0),
                                                                                         "start_in_second": int(t_start - t0)})
    time.sleep(8)
    return data


def main():
    global D
    D, logins = dashboards()
    for k, (name, victims) in enumerate(CASES):
        case("4.%02d" % (10 + 10 * k), name, victims)
    st = ssh(GATEWAYS[0]["ip"], "schild cluster status | head -14")[1]
    R.check("4.90", "`schild cluster status` on gw-1 after both cases", "info", st.splitlines())


main()

#!/usr/bin/env python3
"""c2d: `kill -9` of one gateway while blocks are set on the others. After its start, does it hold every block
the others hold, and after how long is it ready? TEST ONLY.

Blocks are set at 20 a second, in turn on the seven gateways that stay up, for 30 s. After 8 s the schild
process of one gateway is killed with SIGKILL; systemd starts it again as the unit of the package says (1.02 of c1
names the setting). load-1 asks the health port of that gateway every 50 ms. At the first 200 it asks the gateway,
as a visitor, for every address whose block call was answered at least one second before.
"""
import http.client
import sys
import threading
import time

from lib import GATEWAYS, HEALTH_PORT, Results, address, dashboards, each, get, now, ssh, summary

R = Results("c2d")
N = len(GATEWAYS)
VICTIM = int(sys.argv[1]) - 1 if len(sys.argv) > 1 else 4
RATE, SECONDS, KILL_AT = 20, 30, 8
BASE = int(sys.argv[2]) if len(sys.argv) > 2 else 40000


def ready(g):
    try:
        c = http.client.HTTPConnection(g["ip"], HEALTH_PORT, timeout=1)
        c.request("GET", "/readyz")
        return c.getresponse().status
    except OSError:
        return 0


def main():
    D, logins = dashboards()
    v = GATEWAYS[VICTIM]
    up = [i for i in range(N) if i != VICTIM]
    before = each(D, lambda d: d.block_total())
    R.check("2d.00", "a session on every gateway, %s is ready" % v["name"], all(x == 200 for x in logins) and ready(v) == 200, {"login_status": logins})
    sent, lock = [], threading.Lock()
    t0 = now()

    def work(wk):
        for i in range(wk, RATE * SECONDS, 8):
            d = t0 + i / float(RATE) - now()
            if d > 0:
                time.sleep(d)
            a = address(BASE + i)
            st, js = D[up[i % len(up)]].block(a)
            with lock:
                sent.append({"address": a, "status": st, "acked": now(), "on": GATEWAYS[up[i % len(up)]]["name"]})

    ts = [threading.Thread(target=work, args=(wk,)) for wk in range(8)]
    for t in ts:
        t.start()
    time.sleep(KILL_AT)
    pid0 = ssh(v["ip"], "systemctl show -p MainPID --value schild")[1].strip()
    t_kill = now()
    rc, out = ssh(v["ip"], "kill -9 %s; date +%%s.%%N" % pid0)
    answers, t_down, t_ready = [], None, None
    while now() - t_kill < 120:
        s = ready(v)
        answers.append((round(now() - t_kill, 2), s))
        if s != 200 and t_down is None:
            t_down = now()
        if s == 200 and t_down is not None:
            t_ready = now()
            break
        time.sleep(0.05)
    with lock:
        due = [x for x in sent if x["status"] == 200 and x["acked"] <= (t_ready or now()) - 1.0]
    codes = each(due, lambda x: get(v["ip"], "/self/k", claim=x["address"]), threads=32)
    t_probed = now()
    missing = [dict(x, answer=c, acked_s_before_ready=round((t_ready or now()) - x["acked"], 2)) for x, c in zip(due, codes) if c != 403]
    pid1 = ssh(v["ip"], "systemctl show -p MainPID -p NRestarts -p ActiveEnterTimestamp schild | tr '\\n' ' '")[1].strip()
    seq, last = [], None
    for t, s in answers:
        if s != last:
            seq.append([t, s])
            last = s
    R.check("2d.01", "%s killed with SIGKILL while blocks are set on the others: systemd starts it again and it is ready" % v["name"],
            t_ready is not None, {"pid_before": pid0, "unit_after": pid1, "not_ready_seen_after_s": None if t_down is None else round(t_down - t_kill, 2),
                                  "ready_after_s": None if t_ready is None else round(t_ready - t_kill, 2),
                                  "answers_of_listen_health_s_after_the_kill": seq[:20]})
    R.check("2d.02", "at its first 200 it refuses every address whose block was answered at least 1 s before (%d addresses, asked within %.1f s)"
            % (len(due), t_probed - (t_ready or t_probed)), t_ready is not None and not missing,
            {"asked": len(due), "not_refused": len(missing), "answers": sorted(set(str(c) for c in codes))}, missing[:10])
    for t in ts:
        t.join()
    time.sleep(5)
    want = set(x["address"] for x in sent if x["status"] == 200)
    totals = each(D, lambda d: d.block_total())
    have = [None if t is None or b is None else t - b for t, b in zip(totals, before)]
    R.check("2d.03", "5 s after the last block every gateway counts all %d blocks of the scenario more than before, the restarted one too "
            "(`total` of GET /blocks; the list itself ends at 500 items)" % len(want),
            all(h == len(want) for h in have), {"blocks_set": len(want), "block_calls_not_200": sum(1 for x in sent if x["status"] != 200),
                                                "counted_more_than_before_per_gateway": have, "counted_now": totals, "restarted": v["name"]})
    codes = each(sorted(want), lambda a: get(v["ip"], "/self/k", claim=a), threads=32)
    R.check("2d.04", "the restarted gateway refuses every one of them", all(c == 403 for c in codes),
            {"asked": len(codes), "answers": {str(c): codes.count(c) for c in set(codes)}})
    st = ssh(v["ip"], "schild cluster status | head -12")[1]
    line = [l for l in st.splitlines() if l.startswith("Blocks")]
    R.check("2d.06", "`schild cluster status` on the restarted gateway names the number of blocks that run, as GET /blocks counts them",
            bool(line) and str(totals[VICTIM]) in line[0], {"status_line": line, "total_of_get_blocks": totals[VICTIM],
                                                           "status_line_on_gw_1": [l for l in ssh(GATEWAYS[0]["ip"], "schild cluster status")[1].splitlines() if l.startswith("Blocks")]})
    R.check("2d.05", "`schild cluster status` on the restarted gateway", "info", st.splitlines())


main()

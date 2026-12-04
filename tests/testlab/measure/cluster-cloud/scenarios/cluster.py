#!/usr/bin/env python3
"""Turns the cluster of the lab off or on again, for the comparison step of c20. TEST ONLY.

    cluster.py off    `cluster.enabled: false` in /etc/schild/schild.yaml of every gateway, then a restart
    cluster.py on     `cluster.enabled: true` again, then a restart

Nothing else in the file changes. With the cluster off every gateway serves alone: it shares no block, no limit
and no login. The balancer still spreads over all of them. `off` is for a measurement straight to the gateways
at the end of a run. Writes results/cluster-<off|on>.json.
"""
import http.client
import sys
import time

from lib import GATEWAYS, HEALTH_PORT, Results, each, get, address, now, ssh

MODE = sys.argv[1] if len(sys.argv) > 1 else ""
if MODE not in ("off", "on"):
    raise SystemExit("cluster.py off | on")
R = Results("cluster-" + MODE)
WANT = "false" if MODE == "off" else "true"
# the key `enabled` of the block `cluster:` only, whatever follows in the block
EDIT = ("sed -i '/^cluster:/,/^[^ ]/ s/^\\( *enabled:\\) .*/\\1 %s/' /etc/schild/schild.yaml && "
        "sed -n '/^cluster:/,/^[^ ]/p' /etc/schild/schild.yaml | grep -c 'enabled: %s' && systemctl restart schild; systemctl is-active schild" % (WANT, WANT))


def ready(g):
    try:
        c = http.client.HTTPConnection(g["ip"], HEALTH_PORT, timeout=2)
        c.request("GET", "/readyz")
        return c.getresponse().status
    except OSError:
        return 0


def main():
    out = each(GATEWAYS, lambda g: ssh(g["ip"], EDIT, 60)[1].split())
    R.check("cl.01", "cluster.enabled: %s written on every gateway (one line changed) and schild restarted" % WANT,
            all(x == ["1", "active"] for x in out), {"per_gateway": out})
    end, h, w = now() + 180, [], []
    while now() < end:
        h = each(GATEWAYS, ready)
        w = each(GATEWAYS, lambda g: get(g["ip"], "/self/ready", claim=address(1)))
        if all(x == 200 for x in h + w):
            break
        time.sleep(3)
    R.check("cl.02", "every gateway is ready again (listen.health) and serves the website", all(x == 200 for x in h + w),
            {"listen_health": h, "website_port": w})
    st = each(GATEWAYS, lambda g: ssh(g["ip"], "schild cluster status")[1])
    R.check("cl.03", "`schild cluster status` on gw-1 and on the last gateway after the change", "info",
            {"gw_1": st[0].splitlines()[:8], "last": st[-1].splitlines()[:8]})


main()

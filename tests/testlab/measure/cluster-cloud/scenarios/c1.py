#!/usr/bin/env python3
"""c1 setup: every gateway ready behind the balancer, names, `schild cluster status`, one login for all. TEST ONLY."""
import http.client
import re
import socket
import ssl

from lib import GATEWAYS, HEALTH_PORT, LAB, SITE, Conn, Results, dashboards, each, get, ssh

R = Results("c1")
S = "c1"
N = len(GATEWAYS)


def health(g):
    try:
        c = http.client.HTTPConnection(g["ip"], HEALTH_PORT, timeout=4)
        c.request("GET", "/readyz")
        return c.getresponse().status
    except OSError as e:
        return repr(e)


def main():
    h = each(GATEWAYS, health)
    w = each(GATEWAYS, lambda g: get(g["ip"], "/.schild/readyz", claim="198.18.0.1"))
    R.check("1.01", "every gateway answers 200 on health_listen and on /.schild/readyz of the website port (TLS, PROXY header)",
            all(x == 200 for x in h + w), {"listen_health": h, "website_port": w})

    ver = each(GATEWAYS, lambda g: ssh(g["ip"], "dpkg-query -W -f '${Version}' schild; echo; sha256sum /usr/bin/schild | cut -d' ' -f1; hostname; nproc; "
                                              "awk '/MemTotal/{print int($2/1024)}' /proc/meminfo; uname -m; "
                                              "systemctl show schild -p Restart -p RestartUSec -p ActiveState | tr '\\n' ' '")[1].strip().splitlines())
    R.check("1.02", "the package under test on every gateway, the host names, cores and memory, and what systemd does when the process dies",
            "info", {g["name"]: v for g, v in zip(GATEWAYS, ver)})
    versions = sorted(set(v[0] for v in ver if v))
    R.check("1.03", "every gateway runs the same released package", len(versions) == 1 and len(ver) == N, {"versions": versions})

    st = each(GATEWAYS, lambda g: ssh(g["ip"], "schild cluster status")[1])
    names = [v[2] if len(v) > 2 else "?" for v in ver]
    listed = [sum(1 for n in set(names) if re.search(r"\b%s\b" % re.escape(n), s)) for s in st]
    R.check("1.04", "`schild cluster status` on every gateway lists all %d members by their host names" % N, all(x == N for x in listed),
            {"members_named_per_gateway": listed, "host_names": names, "status_of_gw_1": st[0].splitlines()[:30]}, st)

    D, logins = dashboards()
    R.check("1.05", "the dashboard login set on gw-1 works on every gateway", all(x == 200 for x in logins), {"login_status": logins})
    G = [d.group() for d in D]
    R.check("1.06", "GET /group on every gateway: a group, active, %d members" % N,
            all(g.get("mode") == "group" and g.get("state") == "active" and len(g.get("members", [])) == N for g in G),
            {"mode": [g.get("mode") for g in G], "state": [g.get("state") for g in G], "members": [len(g.get("members", [])) for g in G],
             "member_names_on_gw_1": sorted(m.get("name", "?") for m in G[0].get("members", [])),
             "clock_skew_ms_on_gw_1": [m.get("clock_skew_ms") for m in G[0].get("members", [])]}, G[0])

    ov = [d.call("GET", "/overview")[1] or {} for d in D]
    reasons = [sorted(r.get("code") for r in (o.get("baseline") or {}).get("reasons", [])) for o in ov]
    R.check("1.06b", "the start page of every gateway carries no notice (GET /overview, baseline.reasons) in a cluster set up as the guide says",
            all(not r for r in reasons), {"baseline_state": [(o.get("baseline") or {}).get("state") for o in ov], "reasons": reasons,
                                          "config_of_the_members_as_gw_1_sees_them": {m.get("name", "?"): m.get("config") for m in G[0].get("members", [])},
                                          "shared_state_as_gw_1_sees_it": {m.get("name", "?"): m.get("shared_state") for m in G[0].get("members", [])}},
            "health_listen and cluster.listen differ from gateway to gateway in this setup; the comparison leaves both out")

    # through the balancer: HTTPS, 48 requests on new connections
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    codes, bodies = {}, set()
    for i in range(6 * N):
        try:
            c = http.client.HTTPSConnection(SITE, 443, timeout=5, context=ctx)
            c.request("GET", "/c1/%d" % i, headers={"User-Agent": "Mozilla/5.0 (measure MVP-39)"})
            r = c.getresponse()
            body = r.read().decode("utf-8", "replace").strip()
            codes[r.status] = codes.get(r.status, 0) + 1
            bodies.add(re.sub(r"\d+\.\d+\.\d+\.\d+", "<address>", body))
            c.close()
        except OSError as e:
            codes[repr(e)[:40]] = codes.get(repr(e)[:40], 0) + 1
    R.check("1.07", "%d HTTPS requests through the balancer on new connections: all 200, the application is told one visitor address" % (6 * N),
            list(codes) == [200] and len(bodies) == 1, {"codes": codes, "bodies": sorted(bodies)})

    # Port 80 of the balancer runs without the PROXY protocol, and the gateways take a PROXY header from the balancer.
    # What does a gateway do with a PROXY header a client sends itself through port 80?
    out = {}
    for label, head in (("without a header", b""), ("with a PROXY header of the client", b"PROXY TCP4 198.18.0.9 198.18.0.10 40000 80\r\n")):
        try:
            s = socket.create_connection((SITE, 80), timeout=5)
            s.sendall(head + b"GET /c1/port80 HTTP/1.1\r\nHost: " + SITE.encode() + b"\r\nConnection: close\r\n\r\n")
            d = s.recv(4096)
            s.close()
            out[label] = d.split(b"\r\n")[0].decode("utf-8", "replace") if d else "closed without an answer"
        except OSError as e:
            out[label] = repr(e)
    R.check("1.08", "port 80 of the balancer (no PROXY protocol): the answer to a request, and to a request whose client sends a PROXY header itself",
            "info", out)
    R.check("1.09", "the lab", "info", {"gateways": N, "load_clients": len(LAB["loads"]), "balancer": LAB["balancer_type"], "schild": LAB["schild_version"]})


main()

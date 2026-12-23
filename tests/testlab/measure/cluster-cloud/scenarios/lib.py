"""Helpers of the MVP-39 scenarios. TEST ONLY. Python 3 standard library.

The scenarios run on load-1, inside the private network of the lab. This module reaches the gateways three ways:
- as a visitor: a TLS connection straight to the website port of a gateway, with a PROXY protocol v1 header that
  names the visitor address (the load clients are in the PROXY allow list of the gateways);
- as the operator: the dashboard API on loopback of each gateway, through an SSH port forward;
- as root: a command over SSH (faults, readings of /proc).
Nothing listens on a port of a server that the setup did not open.
"""
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time

HOME = os.environ.get("MVP39_HOME", "/opt/mvp39")
LAB = json.load(open(os.path.join(HOME, "lab.json")))
SITE = LAB["site"]
GATEWAYS = LAB["gateways"]            # [{"name": "gw-1", "ip": "10.39.0.x"}]
LOADS = LAB["loads"]
APP = LAB["app"]
PASSWORD = LAB["dashboard_password"]
HEALTH_PORT = LAB.get("health_port", 8789)
KEY = os.path.join(HOME, "id_ed25519")
SEED = 39
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
       "-o", "UserKnownHostsFile=" + os.path.join(HOME, "known_hosts"), "-o", "ControlMaster=auto",
       "-o", "ControlPath=/run/mvp39-%h", "-o", "ControlPersist=3600", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR"]

_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE       # the certificates come from the ACME test server pebble


def now():
    return time.monotonic()


def pct(values, p):
    v = sorted(values)
    if not v:
        return None
    return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]


def summary(values, digits=1):
    v = [x for x in values if x is not None]
    if not v:
        return {"n": 0}
    return {"n": len(v), "min": round(min(v), digits), "p50": round(pct(v, 0.5), digits), "p95": round(pct(v, 0.95), digits),
            "p99": round(pct(v, 0.99), digits), "max": round(max(v), digits)}


def address(i):
    """Visitor address number i (from 0) of 198.18.0.0/15, the range for benchmarks (RFC 2544). Never a real client."""
    i += 256
    return "198.%d.%d.%d" % (18 + (i >> 16) % 2, (i >> 8) % 256, i % 256)


# ---------------------------------------------------------------------------------------------------------------
# root on a server


def ssh(ip, cmd, timeout=30, stdin=None):
    """Runs cmd as root on the server; answers (exit code, stdout+stderr). The commands of schild read SCHILD_CONFIG."""
    try:
        p = subprocess.run(SSH + ["root@" + ip, "export SCHILD_CONFIG=/etc/schild/caddy.json; " + cmd], capture_output=True, timeout=timeout, input=stdin)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def ssh_popen(ip, cmd):
    return subprocess.Popen(SSH + ["root@" + ip, cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def each(items, fn, threads=16):
    """fn(item) for every item, in parallel; answers the results in order."""
    out = [None] * len(items)

    def run(lo):
        for i in range(lo, len(items), threads):
            try:
                out[i] = fn(items[i])
            except Exception as e:       # a scenario notes what failed and goes on
                out[i] = {"error": repr(e)}

    ts = [threading.Thread(target=run, args=(k,), daemon=True) for k in range(min(threads, len(items)))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


def usage(gw):
    """CPU seconds and resident memory of the schild process, and the CPU counters of the server (seconds)."""
    rc, out = ssh(gw["ip"], "p=$(systemctl show -p MainPID --value schild); awk '/VmRSS/{print $2}' /proc/$p/status; "
                  "awk '{print $14+$15}' /proc/$p/stat; getconf CLK_TCK; head -1 /proc/stat; nproc; "
                  "awk '/MemTotal|MemAvailable/{print $2}' /proc/meminfo; date +%s.%N")
    try:
        ln = out.strip().splitlines()
        hz = float(ln[2])
        c = [int(x) for x in ln[3].split()[1:]]
        return {"rss_mib": round(int(ln[0]) / 1024.0, 1), "cpu_s": int(ln[1]) / hz, "host_busy_s": (sum(c[:8]) - c[3] - c[4]) / hz,
                "host_steal_s": c[7] / hz, "host_total_s": sum(c[:8]) / hz, "cores": int(ln[4]), "mem_total_mib": int(ln[5]) // 1024,
                "mem_available_mib": int(ln[6]) // 1024, "at": float(ln[7])}
    except (ValueError, IndexError):
        return {"error": out[-200:]}


def usage_diff(a, b):
    """What a gateway used between two readings: cores of the schild process, share of the server busy and stolen."""
    try:
        wall = b["at"] - a["at"]
        total = b["host_total_s"] - a["host_total_s"]
        return {"schild_cores": round((b["cpu_s"] - a["cpu_s"]) / wall, 2), "server_busy_share": round((b["host_busy_s"] - a["host_busy_s"]) / total, 3),
                "server_steal_share": round((b["host_steal_s"] - a["host_steal_s"]) / total, 3), "rss_mib": b["rss_mib"]}
    except (KeyError, ZeroDivisionError):
        return {"error": "no reading"}


# ---------------------------------------------------------------------------------------------------------------
# a visitor


class Conn:
    """One kept TLS connection to the website port of a gateway. `claim` is the visitor address named in the
    PROXY header. get() answers the status, 0 for a request that failed."""

    def __init__(self, ip, claim=None, timeout=4.0, port=443):
        self.ip, self.claim, self.timeout, self.port = ip, claim, timeout, port
        self.s = None
        self.buf = b""
        self.error = ""
        self.head = b""
        self.body = b""

    def _open(self):
        raw = socket.create_connection((self.ip, self.port), timeout=self.timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.claim:
            raw.sendall(("PROXY TCP4 %s %s 40000 %d\r\n" % (self.claim, self.ip, self.port)).encode())
        self.s = _ctx.wrap_socket(raw, server_hostname=SITE)
        self.buf = b""

    def get(self, path="/self/w", close=False):
        return self.request("GET", path, close=close)

    def request(self, method, path, body=None, ctype="application/x-www-form-urlencoded", close=False):
        """One request; answers the status, 0 for a request that failed. The answer's header block is kept in
        self.head and its body in self.body."""
        try:
            if self.s is None:
                self._open()
            data = body.encode() if isinstance(body, str) else body
            extra = "Connection: close\r\n" if close else ""
            if data is not None:
                extra += "Content-Type: %s\r\nContent-Length: %d\r\n" % (ctype, len(data))
            self.s.sendall(("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (measure MVP-39)\r\n%s\r\n"
                            % (method, path, SITE, extra)).encode() + (data or b""))
            while b"\r\n\r\n" not in self.buf:
                d = self.s.recv(65536)
                if not d:
                    raise ConnectionError("closed")
                self.buf += d
            head, _, rest = self.buf.partition(b"\r\n\r\n")
            self.head = head
            m = re.match(rb"HTTP/1.1 (\d+)", head)
            n = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
            if n is None and close and method != "HEAD":
                # no length and the connection ends with the answer (the block page): the body is what comes until the end
                try:
                    while True:
                        d = self.s.recv(65536)
                        if not d:
                            break
                        rest += d
                except OSError:
                    pass
                self.body, self.buf = rest, b""
                self.close()
                return int(m.group(1)) if m else 0
            n = int(n.group(1)) if n else 0
            while len(rest) < n:
                d = self.s.recv(65536)
                if not d:
                    raise ConnectionError("closed in the body")
                rest += d
            self.body, self.buf = rest[:n], rest[n:]
            if close or re.search(rb"(?i)\r\nconnection: *close", head):
                self.close()
            return int(m.group(1)) if m else 0
        except Exception as e:
            self.error = repr(e)
            self.close()
            return 0

    def close(self):
        try:
            if self.s:
                self.s.close()
        except OSError:
            pass
        self.s = None


def get(ip, path="/self/w", claim=None, timeout=4.0):
    c = Conn(ip, claim, timeout)
    try:
        return c.get(path, close=True)
    finally:
        c.close()


class Watch:
    """Polls one visitor address on several gateways on kept connections and notes when each first answers the
    wanted status. open() makes the connections and waits until every gateway answered once (so the time of a
    TLS handshake is not part of a measurement). With bursts=True the polling rests until burst(seconds) is
    called: a block that only a request of the client can cause needs no polling between its requests."""

    def __init__(self, gateways, addr, want, pause=0.002, bursts=False):
        self.gateways, self.addr, self.want, self.pause = gateways, addr, want, pause
        self.first, self.before, self.stop = {}, {}, False
        self.active_until = 0.0 if bursts else float("inf")
        self.opened = threading.Semaphore(0)
        self.threads = [threading.Thread(target=self._run, args=(g,), daemon=True) for g in gateways]

    def burst(self, seconds):
        self.active_until = max(self.active_until, now() + seconds)

    def _run(self, g):
        c = Conn(g["ip"], claim=self.addr, timeout=3.0)
        self.before[g["name"]] = c.get()
        self.opened.release()
        while not self.stop:
            if now() > self.active_until:
                time.sleep(0.01)
                continue
            if c.get() == self.want:
                self.first[g["name"]] = now()
                break
            time.sleep(self.pause)
        c.close()

    def open(self):
        for t in self.threads:
            t.start()
        for _ in self.threads:
            self.opened.acquire(timeout=5)
        return self

    def seen(self):
        return len(self.first)

    def wait(self, timeout=10.0):
        end = now() + timeout
        for t in self.threads:
            t.join(max(0.0, end - now()))
        self.stop = True
        return dict(self.first)


# ---------------------------------------------------------------------------------------------------------------
# the operator: the dashboard API of every gateway through an SSH port forward


def tunnels():
    """Opens one SSH connection per gateway that forwards a local port to the dashboard on loopback of the gateway."""
    for i, g in enumerate(GATEWAYS):
        g["port"] = 18800 + i + 1
        if ssh(g["ip"], "true", 20)[0] != 0:
            raise SystemExit("no SSH to %s" % g["name"])
        s = socket.socket()
        busy = s.connect_ex(("127.0.0.1", g["port"])) == 0
        s.close()
        if not busy:
            subprocess.run(SSH + ["-O", "forward", "-L", "%d:127.0.0.1:8788" % g["port"], "root@" + g["ip"]], check=True)


_local = threading.local()


class Dash:
    """The dashboard API of one gateway with one session. Every thread keeps a connection of its own."""

    def __init__(self, gw):
        self.gw, self.cookie, self.csrf = gw, None, None

    def call(self, method, path, body=None, timeout=20.0):
        h = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            h["X-CSRF-Token"] = self.csrf
        pool = _local.__dict__.setdefault("pool", {})
        for attempt in (0, 1):
            c = pool.get(self.gw["port"])
            try:
                if c is None:
                    c = pool[self.gw["port"]] = http.client.HTTPConnection("127.0.0.1", self.gw["port"], timeout=timeout)
                c.request(method, "/api/v0" + path, body=data, headers=h)
                r = c.getresponse()
                raw = r.read()
                break
            except Exception as e:
                c.close()
                pool.pop(self.gw["port"], None)
                if attempt:
                    return 0, {"error": repr(e)}
        m = re.search(r"(schild_session=[^;]+)", r.getheader("Set-Cookie") or "")
        if m and r.status == 200:
            self.cookie = m.group(1)
        try:
            js = json.loads(raw) if raw else None
        except ValueError:
            js = raw.decode("utf-8", "replace")[:300]
        if isinstance(js, dict) and js.get("csrf_token"):
            self.csrf = js["csrf_token"]
        return r.status, js

    def login(self):
        return self.call("POST", "/auth/login", {"user": "admin", "password": PASSWORD})

    def block(self, addr, duration=3600):
        return self.call("POST", "/blocks", {"address": addr, "duration_s": duration, "reason": "MVP-39 measurement"})

    def unblock(self, incident):
        return self.call("POST", "/incidents/%s/unblock" % incident, {"false_positive": False})

    def blocks(self):
        """Addresses of the running blocks this gateway lists; None when the call failed. The API answers at most
        500 items and takes no cursor (seen in this run); block_total() is the count of all."""
        st, js = self.call("GET", "/blocks", timeout=40)
        if st != 200 or not isinstance(js, dict):
            return None
        return [b.get("client") for b in js.get("items", [])]

    def block_total(self):
        """How many blocks run on this gateway (`total` of GET /blocks); None when the call failed."""
        st, js = self.call("GET", "/blocks", timeout=40)
        return js.get("total") if st == 200 and isinstance(js, dict) else None

    def group(self):
        st, js = self.call("GET", "/group")
        return js if st == 200 and isinstance(js, dict) else {"status": st, "body": js}


def dashboards():
    """A logged in session on every gateway; answers (sessions, login statuses)."""
    tunnels()
    D = [Dash(g) for g in GATEWAYS]
    return D, [d.login()[0] for d in D]


# ---------------------------------------------------------------------------------------------------------------
# the load client


def loadgen_cmd(seconds, rate, conns, tag, straight=False, clients=200, timeline=False):
    """The command line of one load client. Through the balancer: TLS, the balancer writes the PROXY header and the
    gateway sees the address of the load client. Straight: to every gateway, loadgen writes the header itself."""
    targets = ",".join(g["ip"] for g in GATEWAYS) if straight else SITE
    return ("loadgen -targets %s -port 443 -tls -host %s -conns %d -rate %s -seconds %s -tag self/%s -clients %d%s%s"
            % (targets, SITE, conns, rate, seconds, tag, clients, "" if straight else " -proxy=false", " -timeline" if timeline else ""))


class LoadRun:
    """loadgen on several load clients at once; result() waits and answers one JSON object per client."""

    def __init__(self, cmd, clients=None):
        self.clients = clients or LOADS
        self.procs = [ssh_popen(c["ip"], "ulimit -n 65536; " + cmd) for c in self.clients]

    def result(self):
        out = []
        for c, p in zip(self.clients, self.procs):
            raw = p.communicate()[0].decode("utf-8", "replace")
            try:
                r = json.loads(raw.strip().splitlines()[-1])
            except (ValueError, IndexError):
                r = {"error": raw[-300:]}
            r["client"] = c["name"]
            out.append(r)
        return out


def load_sum(rs):
    """Adds the reports of several load clients. Latency: the worst of the clients for every quantile."""
    ok = [r for r in rs if "sent" in r]
    if not ok:
        return {"error": rs}
    codes = {}
    for r in ok:
        for k, v in r["codes"].items():
            codes[k] = codes.get(k, 0) + v
    return {"clients": len(ok), "sent": sum(r["sent"] for r in ok), "failed": sum(r["failed"] for r in ok), "codes": codes,
            "requests_per_s": round(sum(r["requests_per_s"] for r in ok), 1),
            "latency_ms": {q: round(max(r["latency_ms"][q] for r in ok), 2) for q in ("p50", "p95", "p99", "max")},
            "client_cpu_share": [round(r["client_cpu_share"], 3) for r in ok], "client_cpus": [r["client_cpus"] for r in ok]}


# ---------------------------------------------------------------------------------------------------------------
# results


class Results:
    """The checks of one scenario. verdict: pass, fail, info (seen, not judged) or number (a measurement)."""

    def __init__(self, scenario):
        self.scenario, self.checks = scenario, []
        self.started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def check(self, cid, what, ok, data=None, evidence=None):
        verdict = ok if isinstance(ok, str) else ("pass" if ok else "fail")
        self.checks.append({"id": cid, "what": what, "verdict": verdict, "data": data, "evidence": evidence if verdict == "fail" else None})
        print("%-6s %-6s %s\n       %s" % (cid, verdict.upper(), what, json.dumps(data)[:1500]), flush=True)
        self.save()

    def save(self):
        os.makedirs(os.path.join(HOME, "results"), exist_ok=True)
        path = os.path.join(HOME, "results", self.scenario + ".json")
        with open(path + ".tmp", "w") as f:
            json.dump({"scenario": self.scenario, "seed": SEED, "started_at": self.started,
                       "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "checks": self.checks}, f, indent=1)
        os.replace(path + ".tmp", path)


# ---------------------------------------------------------------------------------------------------------------
# how the balancer spreads the traffic


def served(D):
    """Requests every gateway counted itself since its start (GET /overview, counters_24h.requests); None: no answer."""
    def one(d):
        st, js = d.call("GET", "/overview")
        if st in (401, 403):               # a gateway that was restarted may ask for the login again
            d.login()
            st, js = d.call("GET", "/overview")
        return ((js or {}).get("counters_24h") or {}).get("requests") if st == 200 and isinstance(js, dict) else None
    return each(D, one)


def open_connections(gateways=None):
    """Established TCP connections on the website port of every gateway, as the kernel lists them."""
    def one(g):
        rc, out = ssh(g["ip"], "ss -Htn state established '( sport = :443 )' | wc -l")
        return int(out.strip()) if rc == 0 and out.strip().isdigit() else None
    return each(gateways or GATEWAYS, one)


def spread(values):
    """Share of every gateway in percent, and the spread: min, max, max/min."""
    v = [x for x in values if x is not None]
    total = sum(v)
    if not v or total <= 0:
        return {"per_gateway": values, "total": total}
    return {"per_gateway": values, "total": total, "share_percent": [None if x is None else round(100.0 * x / total, 2) for x in values],
            "min": min(v), "max": max(v), "max_by_min": round(max(v) / float(min(v)), 3) if min(v) > 0 else None}


def diff(a, b):
    return [None if x is None or y is None else y - x for x, y in zip(a, b)]

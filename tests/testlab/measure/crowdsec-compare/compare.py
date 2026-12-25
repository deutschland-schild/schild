#!/usr/bin/env python3
"""Sends the same requests to the CrowdSec engine and to schild and compares which hub rules each of them reports.
See README.md. TEST ONLY: everything runs on 127.0.0.1.
"""
import argparse
import base64
import collections
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import cases

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "../../../.."))
SNAPSHOT = os.path.join(REPO, "gateway/internal/feature/waf_crowdsec/snapshot.json")
NOTICE = os.path.join(REPO, "gateway/internal/feature/waf_crowdsec/snapshot.NOTICE")
IMAGE = "crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42"
COLLECTION = "crowdsecurity/appsec-virtual-patching"
APPSEC_CONFIG = "crowdsecurity/virtual-patching"
KEY = "compare-testonly-appsec-key"
WORKERS = 8

# The start script of the image downloads the hub, this one takes the files that are there.
BOOT = """#!/bin/sh
set -e
rsync -a --ignore-existing /staging/etc/crowdsec/ /etc/crowdsec/
mkdir -p /var/lib/crowdsec/data
rsync -a --ignore-existing /staging/var/lib/crowdsec/ /var/lib/crowdsec/
cscli machines add -a --force
cscli bouncers add compare -k %s
exec crowdsec
""" % KEY

CADDYFILE = """# TEST ONLY
{
	auto_https off
	servers {
		trusted_proxies static 127.0.0.1/32
	}
	schild {
		node_name crowdsec-compare
		data_dir "%(data)s"
		dashboard {
			listen 127.0.0.1:%(dashboard)d
		}
		metrics {
			listen 127.0.0.1:%(metrics)d
		}
		agentapi {
			enabled off
		}
		waf {
			max_concurrent_evals 64
			crs {
				state detect
			}
			crowdsec {
				state detect
				auto_update off
			}
		}
		bots {
			ranges_fetch off
		}
	}
}

http://shop.test:%(port)d {
	bind 127.0.0.1
	schild
	respond "ok"
}
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(what, server, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if server.ask("GET", "/", {}, b"", "192.0.2.1") == 200:
            return
        time.sleep(0.2)
    log = server.log_text()[-3000:]
    server.stop()
    raise SystemExit("%s\n%s is not ready after %d s" % (log, what, seconds))


def hub_index(cache):
    """The index of the hub at the commit of the snapshot in the gateway, so both engines have the same rules."""
    snapshot = json.load(open(SNAPSHOT))
    if not os.path.exists(cache):
        url = "https://raw.githubusercontent.com/crowdsecurity/hub/%s/.index.json" % snapshot["hub_commit"]
        with urllib.request.urlopen(url, timeout=60) as r, open(cache, "wb") as f:
            shutil.copyfileobj(r, f)
    raw = open(cache, "rb").read()
    if hashlib.sha256(raw).hexdigest() != snapshot["index_sha256"]:
        raise SystemExit("%s is not the index of the snapshot (hub commit %s)" % (cache, snapshot["hub_commit"]))
    return json.loads(raw), {r["name"]: base64.b64decode(r["content"]).decode() for r in snapshot["rules"]}


class Engine:
    """The CrowdSec engine in a container. No account and no name server: it finds nobody outside."""

    def __init__(self, work, index):
        self.name = "schild-crowdsec-compare-%d" % os.getpid()
        tree = os.path.join(work, "crowdsec")
        for d in ("appsec-rules", "appsec-configs", "acquis.d"):
            os.makedirs(os.path.join(tree, d))
        for rule in index["collections"][COLLECTION]["appsec-rules"]:
            self.write(tree, "appsec-rules/%s.yaml" % rule.split("/")[1], base64.b64decode(index["appsec-rules"][rule]["content"]))
        self.write(tree, "appsec-configs/virtual-patching.yaml", base64.b64decode(index["appsec-configs"][APPSEC_CONFIG]["content"]))
        self.write(tree, "acquis.d/appsec.yaml", ("source: appsec\nlisten_addr: 0.0.0.0:7422\nappsec_configs: [%s]\nlabels: {type: appsec}\n" % APPSEC_CONFIG).encode())
        self.write(tree, "boot.sh", BOOT.encode())
        self.docker("create", "--name", self.name, "--dns", "127.0.0.1", "-p", "127.0.0.1::7422", "--entrypoint", "/bin/sh", IMAGE, "/etc/crowdsec/boot.sh")
        self.docker("cp", tree + "/.", self.name + ":/etc/crowdsec/")
        self.docker("start", self.name)
        self.port = int(self.docker("port", self.name, "7422/tcp").split(":")[-1])
        wait_for("the CrowdSec engine", self)

    @staticmethod
    def write(tree, name, content):
        with open(os.path.join(tree, name), "wb") as f:
            f.write(content)

    @staticmethod
    def docker(*args):
        p = subprocess.run(["docker", *args], capture_output=True, text=True)
        if p.returncode:
            raise SystemExit("docker %s: %s" % (args[0], p.stderr.strip()))
        return p.stdout + p.stderr if args[0] == "logs" else p.stdout.strip()

    def ask(self, method, target, headers, body, ip):
        """As a bouncer does: it has read the request, chunked or not, and hands it on."""
        about = {"X-Crowdsec-Appsec-Ip": ip, "X-Crowdsec-Appsec-Uri": target, "X-Crowdsec-Appsec-Host": "shop.test",
                 "X-Crowdsec-Appsec-Verb": method, "X-Crowdsec-Appsec-Api-Key": KEY}
        return send(self.port, "POST", "/", {"Host": "shop.test", **about, **headers}, body)

    def log_text(self):
        return self.docker("logs", self.name)

    def reported(self):
        """Client address to the rules the log names for it."""
        rules = collections.defaultdict(set)
        for m in re.finditer(r"WAF block: (\S+) from (\S+) ", self.log_text()):
            rules[m[2]].add(m[1])
        return rules

    def stop(self):
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


class Gateway:
    """schild run with the hub rules and the CRS in the state detect: every request passes and leaves an event."""

    def __init__(self, work, binary):
        self.port = free_port()
        self.events, self.log = os.path.join(work, "events"), os.path.join(work, "schild.log")
        config = os.path.join(work, "Caddyfile")
        with open(config, "w") as f:
            f.write(CADDYFILE % {"data": os.path.join(work, "data"), "port": self.port, "dashboard": free_port(), "metrics": free_port()})
        self.proc = subprocess.Popen([binary, "run", "--config", config], cwd=work, stdout=open(self.log, "w"), stderr=subprocess.STDOUT,
                                     env={**os.environ, "SCHILD_EVENTS_NDJSON_DIR": self.events})
        wait_for("schild", self)

    def ask(self, method, target, headers, body, ip, chunked=False):
        return send(self.port, method, target, {"Host": "shop.test", "X-Forwarded-For": ip, **headers}, body, chunked)

    def log_text(self):
        return open(self.log).read()

    def reported(self):
        rules = collections.defaultdict(set)
        with open(os.path.join(self.events, "events.ndjson")) as f:
            for line in f:
                event = json.loads(line)
                if event["type"] != "schild.request.evaluated.v1":
                    continue
                for r in event["data"].get("rules", []):
                    if r["repository"] == "crowdsec":
                        rules[event["data"]["client"]["ip"]].add(r["crowdsec"]["name"])
        return rules

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(30)


def send(port, method, target, headers, body, chunked=False):
    """One request, byte for byte as the case has it. Answers the status, 0 without an answer."""
    lines = ["%s %s HTTP/1.1" % (method, target), "User-Agent: Mozilla/5.0 compare", "Connection: close", *("%s: %s" % h for h in headers.items())]
    if chunked:
        lines.append("Transfer-Encoding: chunked")
        body = b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + 7]), body[i:i + 7]) for i in range(0, len(body), 7)) + b"0\r\n\r\n"
    elif body:
        lines.append("Content-Length: %d" % len(body))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=20) as s:
            s.sendall("\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + body)
            answer = b""
            while chunk := s.recv(65536):
                answer += chunk
    except OSError:
        return 0
    m = re.match(rb"HTTP/1\.[01] (\d+)", answer)
    return int(m[1]) if m else 0


def address(case):
    """A /48 of its own for every case, so no limit for a client counts two of them together."""
    return "2001:db8:%x::1" % case["id"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="a development build of schild")
    ap.add_argument("--index", default=os.path.join(tempfile.gettempdir(), "schild-crowdsec-index.json"), help="where the index of the hub is kept")
    ap.add_argument("--out", help="write every case with both answers here")
    a = ap.parse_args()
    index, rules = hub_index(a.index)
    todo, not_made = cases.cases_of(rules)
    work, engine, gateway = tempfile.mkdtemp(prefix="cmp"), None, None
    try:
        engine, gateway = Engine(work, index), Gateway(work, os.path.abspath(a.bin))

        def ask(c):
            request = c["method"], c["target"], c["headers"], base64.b64decode(c["body"]), address(c)
            return engine.ask(*request), gateway.ask(*request, chunked=c["chunked"])

        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            for c, status in zip(todo, pool.map(ask, todo)):
                c["status"] = status
        gateway.stop()  # writes what waits
        time.sleep(1)
        by_engine, by_gateway = engine.reported(), gateway.reported()
    finally:
        if engine:
            engine.stop()
        if gateway and gateway.proc.poll() is None:
            gateway.stop()
        shutil.rmtree(work, ignore_errors=True)
    for c in todo:
        c["crowdsec"], c["schild"] = sorted(by_engine[address(c)]), sorted(by_gateway[address(c)])
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"cases": todo, "not_made": not_made}, f, indent=1)
    sys.exit(report(todo, not_made, rules))


def skipped_rules():
    """The rules schild does not load, with the reason, from the notice next to the snapshot."""
    return dict(re.findall(r"^  (crowdsecurity/\S+) \S+: (\w+)$", open(NOTICE).read(), re.M))


def difference(case, rule, skipped):
    """Why the answers differ: "" when they agree, "?" when nothing here explains it."""
    engine, gateway = set(case["crowdsec"]), set(case["schild"])
    if engine <= gateway and bool(engine) == bool(gateway):
        return ""  # the engine stops at the first rule that matches, schild names them all
    kind = next((v for k, v in case["headers"].items() if k.lower() == "content-type"), "").lower()
    if engine and engine <= set(skipped):
        return "schild does not load the rule: " + ", ".join(skipped[n] for n in sorted(engine))
    if engine == {case["rule"]} and "RAW_BODY" in rule and kind.startswith(("multipart/", "application/xml")):
        return "RAW_BODY of schild has no XML and no multipart (contracts/crowdsec-hub.md, section 3)"
    if gateway and not engine and "json" in kind and not case["headers"]["Content-Type"].startswith("application/json"):
        return "schild reads more content types as JSON"
    return "?"


def report(todo, not_made, rules):
    """Prints the result and answers the exit code."""
    skipped, found, unexplained = skipped_rules(), collections.Counter(), []
    for c in todo:
        why = difference(c, rules[c["rule"]], skipped)
        found[why] += 1
        if why == "?":
            unexplained.append(c)
    silent = [c for c in todo if 0 in c["status"]]
    reached = {n for c in todo for n in c["crowdsec"]}
    print("%d requests for %d rules, %d could not be made" % (len(todo), len(rules), len(not_made)))
    print("%5d  same answer" % found.pop("", 0))
    unknown = found.pop("?", 0)
    for why, n in found.most_common():
        print("%5d  explained: %s" % (n, why))
    print("%5d  NOT EXPLAINED" % unknown)
    for c in unexplained:
        print("       %d %s %s: %s %s, CrowdSec %s, schild %s" % (c["id"], c["kind"], c["rule"], c["method"], c["target"], c["crowdsec"], c["schild"]))
    print("rules no request reached in the CrowdSec engine:", ", ".join(sorted(set(rules) - reached)) or "none")
    if silent:
        print("%d requests got no answer" % len(silent))
    if len(reached) < 0.95 * len(rules):
        print("the engine reported %d of %d rules, the comparison says nothing" % (len(reached), len(rules)))
        return 1
    return 1 if unexplained or silent else 0


if __name__ == "__main__":
    main()

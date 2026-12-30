#!/usr/bin/env python3
"""Load tests of schild with k6 in containers: overhead, attack, reload. See README.md. TEST ONLY."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "../../../.."))
ATTACK = "/suche?q=%3Cscript%3Ealert(1)%3C/script%3E"


class Lab:
    def __init__(self, binary):
        # below the home directory or /tmp Docker sees it, a path of a sandbox it may not
        self.dir = tempfile.mkdtemp(prefix="schild-load-")
        self.config = os.path.join(self.dir, "config")
        os.mkdir(self.config)
        os.chmod(self.dir, 0o755)
        for name in ("backend", "caddy", "schild"):
            shutil.copy(os.path.join(HERE, name + ".Caddyfile"), self.config)
        self.binary = os.path.abspath(binary) if binary else self.build()
        self.env = {**os.environ, "SCHILD_BIN": self.binary, "CONFIG": self.config, "K6": os.path.join(HERE, "k6")}
        self.project = ["docker", "compose", "-p", "schild-load-%d" % os.getpid(), "-f", os.path.join(HERE, "compose.yaml")]

    def build(self):
        out = os.path.join(self.dir, "schild")
        arch = subprocess.run(["docker", "version", "-f", "{{.Server.Arch}}"], check=True, capture_output=True, text=True).stdout.strip()
        subprocess.run(["go", "build", "-o", out, "./cmd/schild"], check=True, cwd=os.path.join(REPO, "gateway"),
                       env={**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": arch})
        return out

    def compose(self, *args, **kw):
        return subprocess.run([*self.project, *args], env=self.env, capture_output=True, text=True, **kw)

    def start(self):
        """Fresh containers, so that no scenario meets what another left behind."""
        self.stop()
        shutil.copy(os.path.join(HERE, "schild.Caddyfile"), self.config)
        up = self.compose("up", "-d")
        if up.returncode:
            raise SystemExit(up.stderr)
        for _ in range(60):
            if self.status("schild", "/") == 200 and self.status("caddy", "/") == 200:
                break
            time.sleep(0.5)
        else:
            raise SystemExit(self.compose("logs", "schild").stdout[-3000:] + "\nschild or Caddy does not answer")
        if self.status("schild", ATTACK) != 403 or self.status("caddy", ATTACK) != 200:
            raise SystemExit("schild does not block, or Caddy does: the numbers would mean nothing")

    def status(self, target, path):
        out = self.compose("exec", "-T", "backend", "wget", "-S", "-q", "-O", "/dev/null", "http://%s:8080%s" % (target, path))
        found = re.findall(r"HTTP/1\.1 (\d+)", out.stderr)
        return int(found[-1]) if found else 0

    def k6(self, script, **env):
        args = [a for k, v in env.items() for a in ("-e", "%s=%s" % (k, v))]
        return subprocess.Popen([*self.project, "run", "--rm", "-T", "k6", "run", "--quiet", *args, "/k6/%s.js" % script], env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def stop(self):
        self.compose("--profile", "run", "down", "-v", "--remove-orphans", "-t", "2")

    def close(self):
        self.stop()
        shutil.rmtree(self.dir, ignore_errors=True)


class Result:
    def __init__(self, k6):
        out, err = k6.communicate()
        try:
            self.metrics = json.loads(out[out.index("{"):])
        except ValueError:
            raise SystemExit("k6 gave no result:\n" + err[-3000:])
        self.dropped = int(self.count("dropped_iterations"))

    def count(self, metric):
        return int(self.metrics.get(metric, {}).get("count", 0))

    def ms(self, metric, stat):
        return self.metrics[metric].get(stat, 0.0)


class Checks:
    def __init__(self):
        self.failed = False

    def __call__(self, ok, text):
        self.failed |= not ok
        print("  [%s] %s" % ("PASS" if ok else "FAIL", text))


def overhead(lab, a, check):
    """schild against Caddy: what it adds to the answer time of a normal visitor."""
    r = Result(lab.k6("overhead", RATE=a.rate, ROUNDS=a.rounds, SECONDS=a.seconds))
    print("  %-8s %9s %9s %9s %9s" % ("ms", "median", "p95", "p99", "requests"))
    for t in ("caddy", "schild"):
        m = "visitor_ms{target:%s}" % t
        print("  %-8s %9.2f %9.2f %9.2f %9d" % (t, r.ms(m, "med"), r.ms(m, "p(95)"), r.ms(m, "p(99)"), r.count("visitor_requests{target:%s}" % t)))
    added = r.ms("visitor_ms{target:schild}", "p(95)") - r.ms("visitor_ms{target:caddy}", "p(95)")
    check(added <= a.max_added_ms, "schild adds %.2f ms at p95 with %d requests/s (limit %.1f ms)" % (added, a.rate, a.max_added_ms))
    for t in ("caddy", "schild"):
        n = r.count("visitor_failed{target:%s}" % t)
        check(n == 0, "every visitor got the page through %s (%d did not)" % (t, n))
    check(r.dropped == 0, "k6 kept its rate (%d requests not sent)" % r.dropped)


def attack(lab, a, check):
    """A flood of expensive requests: do normal visitors still get their page?"""
    r = Result(lab.k6("attack", RATE=100, FLOOD_RATE=a.flood_rate, ATTACKERS=a.attackers, SECONDS=a.seconds))
    for p in ("before", "during"):
        m = "visitor_ms{phase:%s}" % p
        print("  visitors %-7s median %.2f ms, p95 %.2f ms, p99 %.2f ms" % (p, r.ms(m, "med"), r.ms(m, "p(95)"), r.ms(m, "p(99)")))
    answers = {s: n for s in ("0", "200", "403", "413", "429", "503") if (n := r.count("flood_requests{status:%s}" % s))}
    print("  flood    %d requests from %d networks (%d not sent), answers by status %s" % (r.count("flood_requests"), a.attackers, r.dropped, answers))
    sent, lost = r.count("visitor_requests{phase:during}"), r.count("visitor_failed{phase:during}")
    check(sent > 0 and lost <= 0.01 * sent, "at least 99 %% of the visitors got the page during the flood (%d of %d)" % (sent - lost, sent))
    p95 = r.ms("visitor_ms{phase:during}", "p(95)")
    check(p95 <= a.max_attack_ms, "visitors waited %.0f ms at p95 during the flood (limit %d ms)" % (p95, a.max_attack_ms))
    check(lab.status("schild", "/") == 200, "schild answers after the flood")


def reload(lab, a, check):
    """schild reload with a changed Caddyfile while visitors come: no request may fail."""
    k6 = lab.k6("reload", RATE=a.rate, SECONDS=2 * a.reloads + 6, RELOADS=a.reloads)
    time.sleep(4)
    path, took = os.path.join(lab.config, "schild.Caddyfile"), []
    text = open(path).read()
    for i in range(1, a.reloads + 1):
        with open(path, "w") as f:
            f.write(text.replace("header X-Config 0", "header X-Config %d" % i))
        t = time.monotonic()
        done = lab.compose("exec", "-T", "schild", "schild", "reload", "--config", "/config-load/schild.Caddyfile")
        took.append(time.monotonic() - t)
        if done.returncode:
            check(False, "reload %d: %s" % (i, done.stderr.strip()[-500:]))
            break
        time.sleep(max(0, 2 - took[-1]))
    r = Result(k6)
    seen = [r.count("config_seen{config:%d}" % i) for i in range(a.reloads + 1)]
    print("  answers by config %s, a reload took up to %.2f s" % (seen, max(took)))
    print("  visitors median %.2f ms, p95 %.2f ms, longest %.0f ms" % tuple(r.ms("visitor_ms", s) for s in ("med", "p(95)", "max")))
    check(all(seen), "every one of the %d reloads came into force" % a.reloads)
    failed = r.count("visitor_failed")
    check(failed == 0, "no request was lost (%d of %d)" % (failed, r.count("visitor_requests")))


SCENARIOS = {"overhead": overhead, "attack": attack, "reload": reload}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scenario", nargs="*", help="overhead, attack, reload (default: all)")
    ap.add_argument("--bin", help="a linux build of schild for the architecture of Docker (default: build one)")
    ap.add_argument("--rate", type=int, default=500, help="requests per second of the visitors in overhead and reload")
    ap.add_argument("--rounds", type=int, default=3, help="overhead: rounds of Caddy and schild in turns")
    ap.add_argument("--seconds", type=int, default=10, help="length of a round, and of each phase of attack")
    ap.add_argument("--max-added-ms", type=float, default=5, help="overhead: limit at p95")
    ap.add_argument("--flood-rate", type=int, default=400)
    ap.add_argument("--attackers", type=int, default=100, choices=range(1, 251), metavar="1..250", help="attack: each in a network of its own")
    ap.add_argument("--max-attack-ms", type=int, default=1000, help="attack: limit for visitors at p95")
    ap.add_argument("--reloads", type=int, default=5)
    a = ap.parse_args()
    if unknown := set(a.scenario) - set(SCENARIOS):
        ap.error("unknown scenario: " + ", ".join(sorted(unknown)))
    lab, check = Lab(a.bin), Checks()
    try:
        for name in a.scenario or SCENARIOS:
            print("== %s: %s" % (name, SCENARIOS[name].__doc__))
            lab.start()
            SCENARIOS[name](lab, a, check)
    finally:
        lab.close()
    sys.exit(1 if check.failed else 0)


if __name__ == "__main__":
    main()

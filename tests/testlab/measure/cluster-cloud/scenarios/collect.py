#!/usr/bin/env python3
"""Merges the checks of the scenarios into one result (contracts/results.schema.json) and a table. TEST ONLY.

    collect.py <directory of the scenario results> <output directory> <name of the run> [git rev]

Writes MVP-39-<name>.json and MVP-39-<name>-checks.md. The table is the appendix of a report; the report itself
is written by the measuring agent.
"""
import json
import os
import sys

ORDER = ["c1", "c2a", "c2b", "c2c", "c2d", "c3", "c3b", "c3c", "c4", "c7", "c11", "learning", "c12", "c13", "c14", "c15", "c16", "c17"]
SCENARIO = {"12": "login_bruteforce", "13": "credential_stuffing", "14": "path_probing"}   # c12 to c14: blocks a scenario of schild sets itself
KILL = [  # the kill clauses of MVP-27 (`kill_if`) a scenario of this run looked at; `hit` is what the checks saw, a human decides
    ("any request waits for a peer or fails because of one (ACME challenge lookups aside)", ["2c.31", "4.10b", "4.20b"]),
    ("a lost, empty or returning member deletes or weakens access state on another", ["2d.02", "2d.03", "2d.04", "16.02", "16.03", "16.04"]),
]


def flat(v, depth=0):
    if isinstance(v, dict):
        return "; ".join("%s %s" % (str(k).replace("_", " "), flat(x, depth + 1)) for k, x in v.items()) if depth < 4 else json.dumps(v)
    if isinstance(v, list):
        return "[" + ", ".join(flat(x, depth + 1) for x in v) + "]"
    return str(v)


def main():
    src, out, name = sys.argv[1], sys.argv[2], sys.argv[3]
    rev = sys.argv[4] if len(sys.argv) > 4 else None
    scen = {}
    for s in ORDER:
        p = os.path.join(src, s + ".json")
        if os.path.exists(p):
            scen[s] = json.load(open(p))
    checks = [(s, c) for s in scen for c in scen[s]["checks"]]
    by_id = {c["id"]: c for _, c in checks}
    metrics = []
    for verdict in ("pass", "fail", "info", "number"):
        metrics.append({"name": "checks", "value": float(sum(1 for _, c in checks if c["verdict"] == verdict)), "unit": "count", "labels": {"verdict": verdict}})
    for s in scen:
        for verdict in ("pass", "fail"):
            metrics.append({"name": "checks", "value": float(sum(1 for c in scen[s]["checks"] if c["verdict"] == verdict)), "unit": "count",
                            "labels": {"scenario": s, "verdict": verdict}})

    def m(mname, value, unit, **labels):
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            metrics.append({"name": mname, "value": float(value), "unit": unit, "labels": {k: str(v) for k, v in labels.items()}})

    for cid, mname in (("2a.10", "block_refused_on_other_gateway"), ("2a.11", "block_refused_on_last_gateway"), ("2a.12", "block_refused_on_own_gateway"),
                       ("2a.20", "lift_let_in_on_other_gateway"), ("2a.21", "lift_let_in_on_last_gateway")):
        d = (by_id.get(cid) or {}).get("data") or {}
        for q in ("min", "p50", "p95", "p99", "max"):
            m(mname, d.get(q), "ms", quantile=q, samples=d.get("n"))
    for cid, c in by_id.items():
        d = c.get("data") or {}
        if cid.startswith("2b.") and "blocks_left" in d:
            m("blocks_left_after_lift", d["blocks_left"], "count", check=cid)
        if cid.startswith("2c.") and isinstance(d, dict) and "phase" in d:
            ph = d["phase"].replace(" ", "_")
            m("blocks_a_second_made", d.get("blocks_a_second_made"), "rps", phase=ph)
            m("every_list_complete_after_last_call", d.get("every_list_complete_s_after_the_last_call"), "s", phase=ph)
            for q in ("p50", "p95", "max"):
                m("block_refused_under_load", (d.get("ms_until_refused_on_the_other_gateways") or {}).get(q), "ms", phase=ph, quantile=q)
                m("load_latency", ((d.get("load") or {}).get("latency_ms") or {}).get(q), "ms", phase=ph, quantile=q)
            m("load_failed_requests", (d.get("load") or {}).get("failed"), "count", phase=ph)
        if cid == "2d.01":
            m("ready_after_kill", d.get("ready_after_s"), "s")
        if cid == "2d.02":
            m("blocks_not_refused_at_ready", d.get("not_refused"), "count")
        if cid.startswith("3.") and isinstance(d, dict) and "requests_per_s" in d:
            lab = {"check": cid, "path": d.get("path", "").replace(" ", "_")}
            m("throughput", d.get("requests_per_s"), "rps", **lab)
            m("failed_requests", d.get("failed"), "count", **lab)
            for q in ("p50", "p95", "p99"):
                m("latency", (d.get("latency_ms") or {}).get(q), "ms", quantile=q, **lab)
        if cid.startswith("3.") and isinstance(d, dict) and "requests_counted_by_each_gateway" in d:
            sp = d["requests_counted_by_each_gateway"]
            m("requests_share_max_by_min", sp.get("max_by_min"), "ratio", check=cid, connections=d.get("connections"))
            for i, x in enumerate(sp.get("share_percent") or []):
                m("requests_share", x, "percent", check=cid, gateway="gw-%d" % (i + 1))
            m("connections_max_by_min", (d.get("open_connections_in_the_middle") or {}).get("max_by_min"), "ratio", check=cid)
        if cid in ("4.10", "4.20"):
            m("failed_requests_at_kill", d.get("load_failed_requests"), "count", check=cid)
            m("new_connections_failed_while_down", d.get("new_connections_failed"), "count", check=cid)
            m("new_connections_while_down", d.get("new_connections_while_down"), "count", check=cid)
            w = ((d.get("distribution") or {}).get("after_the_start_in_windows_of_5_s") or [])
            if w:
                for i, x in enumerate(w[-1].get("share_of_the_killed_percent") or []):
                    m("share_of_killed_gateway_at_end", x, "percent", check=cid, gateway=(d.get("killed") or ["?"] * 9)[i], s_after_start=w[-1].get("to_s"))
        if cid.startswith("7.1") and isinstance(d, dict) and "passed" in d:
            m("limit_passed_max", max(d["passed"]), "count", check=cid, limit=d.get("limit"), bound=d.get("bound"))
            m("limit_passed_min", min(d["passed"]), "count", check=cid, limit=d.get("limit"), bound=d.get("bound"))
    for cid, c in by_id.items():       # run 2: blocks of the scenarios
        d = c.get("data") or {}
        pre, _, num = cid.partition(".")
        if pre in SCENARIO and num.isdigit() and 10 <= int(num) < 80 and isinstance(d, dict):
            lab = {"scenario": SCENARIO[pre], "group": d.get("group")}
            if num.endswith("1") and "summary" in d:
                for q in ("min", "p50", "max"):
                    m("requests_answered_before_block", d["summary"].get(q), "count", quantile=q, threshold=d.get("threshold"), bound=d.get("bound"), **lab)
            for end, mname in (("2", "refused_after_crossing_request"), ("3", "refused_on_last_gateway_after_crossing_request"), ("4", "refused_on_other_gateway_after_first_refusal")):
                if num.endswith(end) and "n" in d:
                    for q in ("min", "p50", "p95", "max"):
                        m(mname, d.get(q), "ms", quantile=q, samples=d.get("n"), **lab)
        if pre in SCENARIO and num == "95":
            for q in ("min", "p50", "p95", "max"):
                m("scenario_block_lift_let_in_on_other_gateway", d.get(q), "ms", quantile=q, samples=d.get("n"), scenario=SCENARIO[pre])
        if cid == "15.01":
            for q in ("min", "p50", "p95", "max"):
                m("let_in_after_block_end", d.get(q), "ms", quantile=q, samples=d.get("n"))
        if cid == "16.01":
            m("ready_after_kill_with_scenario_blocks", d.get("ready_after_s"), "s")
        if cid == "16.02":
            m("scenario_blocks_not_refused_at_ready", d.get("not_refused"), "count", asked=d.get("asked"))
    kill = []
    for expr, ids in KILL:
        seen = [by_id[i] for i in ids if i in by_id]
        if seen:
            kill.append({"expr": expr, "hit": any(c["verdict"] == "fail" for c in seen),
                         "observed": ("checks " + ", ".join("%s %s" % (c["id"], c["verdict"]) for c in seen) + "; a human decides")[:512]})
    fails = sum(1 for _, c in checks if c["verdict"] == "fail")
    lab = (by_id.get("1.09") or {}).get("data") or {}
    info = (by_id.get("1.02") or {}).get("data") or {}
    digest = next((v[1] for v in info.values() if isinstance(v, list) and len(v) > 1 and len(v[1]) == 64), "0" * 64)
    res = {"results_version": 0, "spec": "MVP-39", "run_id": name,
           "started_at": min(s["started_at"] for s in scen.values()), "finished_at": max(s["finished_at"] for s in scen.values()),
           "seed": 39, "profile": "unit", "host": {"os": "Debian 13, cloud servers", "arch": "amd64", "cpus": 4, "mem_mb": 7680},
           "images": [{"name": "schild:0.1.0-alpha.11", "digest": "sha256:" + digest}],
           "hypotheses": ["D3"], "metrics": metrics, "kill_criteria": kill, "verdict": "fail" if fails else "pass",
           "notes": ("%s of a cluster on cloud servers: %s gateways, %s load clients, balancer %s, package %s. The image digest is the "
                     "SHA-256 of /usr/bin/schild of the package. Scenarios %s. Report: tests/results/MVP-39-%s.md. Humans decide on kill criteria.%s"
                     % ("Measurement of the blocks that scenarios of schild set themselves," if "c12" in scen else "First measurement",
                        lab.get("gateways"), lab.get("load_clients"), lab.get("balancer"), lab.get("schild"), " ".join(scen), name,
                        " The learning period of the gateways was ended in the lab by setting the stored first start back (scenario `learning`): "
                        "nothing an operator would do, and no supported way exists." if "learning" in scen else ""))[:8192],
           "artifacts": ["tests/results/MVP-39-%s.md" % name, "tests/results/MVP-39-%s-checks.md" % name]}
    if rev:
        res["git_rev"] = rev
    with open(os.path.join(out, "MVP-39-%s.json" % name), "w") as f:
        json.dump(res, f, indent=1)
        f.write("\n")
    with open(os.path.join(out, "MVP-39-%s-checks.md" % name), "w") as f:
        f.write("# MVP-39 %s: every check\n\nWritten by `scenarios/collect.py` from the results of the scenarios. `number` is a measurement, `info` "
                "something seen and not judged. The report is [MVP-39-%s.md](MVP-39-%s.md).\n" % (name, name, name))
        for s in scen:
            f.write("\n## %s\n\n| Check | What | Result | Seen |\n| --- | --- | --- | --- |\n" % s)
            for c in scen[s]["checks"]:
                if c["id"].endswith(".rows"):
                    continue
                seen = flat(c.get("data")).replace("|", "/").replace("\n", " ")
                if len(seen) > 1400:
                    seen = seen[:1400] + " ..."
                f.write("| %s | %s | %s | %s |\n" % (c["id"], c["what"].replace("|", "/"), {"pass": "PASS", "fail": "FAIL"}.get(c["verdict"], c["verdict"]), seen))
    print("checks: %d pass, %d fail" % (sum(1 for _, c in checks if c["verdict"] == "pass"), fails))


main()

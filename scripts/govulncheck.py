#!/usr/bin/env python3
"""Run govulncheck on one Go module and accept the findings that are reviewed.

govulncheck has no list of accepted findings. This script reads its JSON
output and fails for every vulnerability whose flawed code the module calls,
unless osv-scanner.toml of the module accepts it: an entry of IgnoredVulns
whose id is the id of the finding or one of its aliases, and whose
ignoreUntil is in the future. So one list holds the accepted findings of
both scanners, each with a reason and an end date.

Usage: govulncheck.py <govulncheck binary> <module directory>
"""

import datetime
import json
import pathlib
import subprocess
import sys
import tomllib


def accepted(module: pathlib.Path) -> dict[str, tuple[datetime.datetime, str]]:
    path = module / "osv-scanner.toml"
    if not path.exists():
        return {}
    out = {}
    for entry in tomllib.loads(path.read_text()).get("IgnoredVulns", []):
        until = entry.get("ignoreUntil")
        if not isinstance(until, datetime.datetime):
            sys.exit(f"{path}: {entry.get('id')} has no ignoreUntil, an accepted finding needs an end date")
        if until.tzinfo is None:
            until = until.replace(tzinfo=datetime.timezone.utc)
        out[entry["id"]] = (until, entry.get("reason", ""))
    return out


def messages(text: str):
    decoder, pos = json.JSONDecoder(), 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        obj, pos = decoder.raw_decode(text, pos)
        yield obj


def main() -> int:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    binary, module = sys.argv[1], pathlib.Path(sys.argv[2])
    run = subprocess.run([binary, "-format", "json", "./..."], cwd=module, capture_output=True, text=True)
    if run.returncode != 0:
        sys.stderr.write(run.stderr)
        sys.exit(f"{module}: govulncheck ended with {run.returncode}")
    aliases: dict[str, list[str]] = {}
    summaries: dict[str, str] = {}
    called: dict[str, str] = {}
    for msg in messages(run.stdout):
        if osv := msg.get("osv"):
            aliases[osv["id"]] = osv.get("aliases", [])
            summaries[osv["id"]] = osv.get("summary", "")
        if finding := msg.get("finding"):
            trace = finding.get("trace") or [{}]
            # Only a finding with a function in its trace is code the
            # module calls; the others are imported or required only.
            if trace[0].get("function"):
                called.setdefault(finding["osv"], trace[0].get("module", ""))
    allow = accepted(module)
    now = datetime.datetime.now(datetime.timezone.utc)
    failed = 0
    for vuln in sorted(called):
        ids = [vuln, *aliases.get(vuln, [])]
        entry = next((allow[i] for i in ids if i in allow), None)
        label = f"{vuln} ({', '.join(ids[1:]) or 'no alias'}) in {called[vuln]}: {summaries.get(vuln, '')}"
        if entry and entry[0] > now:
            print(f"{module}: accepted until {entry[0].date()}: {label}\n  reason: {entry[1]}")
        elif entry:
            print(f"::error::{module}: the acceptance ended on {entry[0].date()}: {label}")
            failed += 1
        else:
            print(f"::error::{module}: {label}")
            failed += 1
    if not called:
        print(f"{module}: no vulnerability in code the module calls")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

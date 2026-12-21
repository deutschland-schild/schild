#!/usr/bin/env python3
"""Validate frontmatter, IDs, and required sections across:
- specs/features/*.md (Living Feature Specs: FEAT-NN)
- specs/adr/*.md      (Architecture Decision Records: ADR-NNNN)
- specs/rfcs/*.md     (Change Proposals / RFCs: RFC-NNNN)

Uses the Python standard library only.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_NAMES = {"README.md", "_template.md"}

FEATURE_DOMAINS = {"core", "protection", "platform"}
FEATURE_STATUSES = {"live", "partial", "prototype"}
FEATURE_HEADINGS = [
    "## 1. Purpose & Scope",
    "## 2. Behavior & Rules",
    "## 3. Interfaces & Configuration",
    "## 4. Invariants & Acceptance Criteria",
    "## 5. Known Gaps & Non-Goals",
    "## 6. Code & Verification Map",
]

ADR_STATUSES = {"accepted", "superseded"}
ADR_SCOPES = {"cross-cutting", "gateway", "lab", "relay", "dashboard"}
ADR_HEADINGS = [
    "## Context",
    "## Decision",
    "## Consequences",
]

RFC_STATUSES = {"draft", "accepted", "implemented", "superseded"}
RFC_TIERS = {"2", "3"}
RFC_AREAS = {"gateway", "cluster", "lab", "dashboard", "contracts", "process"}
RFC_HEADINGS = [
    "## 1. Problem & Goal",
    "## 2. Scope & Non-Goals",
    "## 3. Proposed Behavior & Interfaces",
    "## 4. Acceptance Criteria",
    "## 5. Security, Privacy & Operations",
    "## 6. Verification & Documentation Plan",
]


def parse_frontmatter(path: Path) -> tuple[dict[str, str] | None, str, list[str]]:
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    if not text.startswith("---\n"):
        return None, text, [f"{path.relative_to(ROOT)}: missing YAML frontmatter starting with '---'"]
    end = text.find("\n---\n", 4)
    if end == -1:
        return None, text, [f"{path.relative_to(ROOT)}: unterminated YAML frontmatter"]
    raw_fm = text[4:end]
    body = text[end + 5 :]
    meta: dict[str, str] = {}
    for lineno, line in enumerate(raw_fm.splitlines(), start=2):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in line:
            errors.append(f"{path.relative_to(ROOT)}:{lineno}: invalid frontmatter line: {line!r}")
            continue
        key, val = line.split(":", 1)
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        meta[key.strip()] = val
    return meta, body, errors


def check_features() -> tuple[int, list[str]]:
    errors: list[str] = []
    d = ROOT / "specs" / "features"
    if not d.is_dir():
        return 0, ["specs/features/: directory missing"]
    seen_ids: dict[str, Path] = {}
    files = sorted(p for p in d.glob("*.md") if p.name not in SKIP_NAMES)
    if not files:
        return 0, ["specs/features/: expected at least one feature spec"]

    for path in files:
        rel = path.relative_to(ROOT)
        if not re.match(r"^[a-z0-9-]+\.md$", path.name):
            errors.append(f"{rel}: filename must be lowercase kebab-case (.md)")
            continue
        meta, body, fm_errors = parse_frontmatter(path)
        errors.extend(fm_errors)
        if meta is None:
            continue

        fid = meta.get("id", "")
        if not re.match(r"^FEAT-\d{2,}$", fid):
            errors.append(f"{rel}: id {fid!r} must match FEAT-NN")
        elif fid in seen_ids:
            errors.append(f"{rel}: duplicate id {fid!r} (already in {seen_ids[fid].relative_to(ROOT)})")
        else:
            seen_ids[fid] = path

        for req in ("title", "updated", "summary"):
            if not meta.get(req):
                errors.append(f"{rel}: missing required frontmatter field {req!r}")

        if meta.get("updated") and not re.match(r"^\d{4}-\d{2}-\d{2}$", meta["updated"]):
            errors.append(f"{rel}: updated {meta['updated']!r} must use YYYY-MM-DD")

        if meta.get("domain", "") not in FEATURE_DOMAINS:
            errors.append(f"{rel}: domain {meta.get('domain')!r} must be one of {sorted(FEATURE_DOMAINS)}")

        if meta.get("status", "") not in FEATURE_STATUSES:
            errors.append(f"{rel}: status {meta.get('status')!r} must be one of {sorted(FEATURE_STATUSES)}")

        for heading in FEATURE_HEADINGS:
            if heading not in body:
                errors.append(f"{rel}: missing required section {heading!r}")

        if not re.search(r"\*\*AC-1[:*]", body):
            errors.append(f"{rel}: Invariants & Acceptance Criteria must contain at least '**AC-1:**'")

    return len(files), errors


def check_adrs() -> tuple[int, list[str]]:
    errors: list[str] = []
    d = ROOT / "specs" / "adr"
    if not d.is_dir():
        return 0, ["specs/adr/: directory missing"]
    seen_ids: dict[str, Path] = {}
    files = sorted(p for p in d.glob("*.md") if p.name not in SKIP_NAMES)
    if not files:
        return 0, ["specs/adr/: expected at least one ADR file"]

    for path in files:
        rel = path.relative_to(ROOT)
        m = re.match(r"^(\d{4})-[a-z0-9-]+\.md$", path.name)
        if not m:
            errors.append(f"{rel}: filename must match NNNN-short-kebab-slug.md")
            continue
        num = m.group(1)
        meta, body, fm_errors = parse_frontmatter(path)
        errors.extend(fm_errors)
        if meta is None:
            continue

        expected_id = f"ADR-{num}"
        aid = meta.get("id", "")
        if aid != expected_id:
            errors.append(f"{rel}: id {aid!r} must match filename ({expected_id!r})")
        elif aid in seen_ids:
            errors.append(f"{rel}: duplicate id {aid!r} (already in {seen_ids[aid].relative_to(ROOT)})")
        else:
            seen_ids[aid] = path

        for req in ("title", "date", "summary"):
            if not meta.get(req):
                errors.append(f"{rel}: missing required frontmatter field {req!r}")

        if meta.get("date") and not re.match(r"^\d{4}-\d{2}-\d{2}$", meta["date"]):
            errors.append(f"{rel}: date {meta['date']!r} must use YYYY-MM-DD")

        if meta.get("status", "") not in ADR_STATUSES:
            errors.append(f"{rel}: status {meta.get('status')!r} must be one of {sorted(ADR_STATUSES)}")

        if meta.get("scope", "") not in ADR_SCOPES:
            errors.append(f"{rel}: scope {meta.get('scope')!r} must be one of {sorted(ADR_SCOPES)}")

        for heading in ADR_HEADINGS:
            if heading not in body:
                errors.append(f"{rel}: missing required section {heading!r}")

    return len(files), errors


def check_rfcs() -> tuple[int, list[str]]:
    errors: list[str] = []
    d = ROOT / "specs" / "rfcs"
    if not d.is_dir():
        return 0, ["specs/rfcs/: directory missing"]
    seen_ids: dict[str, Path] = {}
    files = sorted(p for p in d.glob("*.md") if p.name not in SKIP_NAMES)
    if not files:
        return 0, ["specs/rfcs/: expected at least one RFC file"]

    for path in files:
        rel = path.relative_to(ROOT)
        m = re.match(r"^(\d{4})-[a-z0-9-]+\.md$", path.name)
        if not m:
            errors.append(f"{rel}: filename must match NNNN-short-kebab-slug.md")
            continue
        num = m.group(1)
        meta, body, fm_errors = parse_frontmatter(path)
        errors.extend(fm_errors)
        if meta is None:
            continue

        expected_id = f"RFC-{num}"
        rid = meta.get("id", "")
        if rid != expected_id:
            errors.append(f"{rel}: id {rid!r} must match filename ({expected_id!r})")
        elif rid in seen_ids:
            errors.append(f"{rel}: duplicate id {rid!r} (already in {seen_ids[rid].relative_to(ROOT)})")
        else:
            seen_ids[rid] = path

        for req in ("title", "updated", "summary"):
            if not meta.get(req):
                errors.append(f"{rel}: missing required frontmatter field {req!r}")

        if meta.get("updated") and not re.match(r"^\d{4}-\d{2}-\d{2}$", meta["updated"]):
            errors.append(f"{rel}: updated {meta['updated']!r} must use YYYY-MM-DD")

        if meta.get("status", "") not in RFC_STATUSES:
            errors.append(f"{rel}: status {meta.get('status')!r} must be one of {sorted(RFC_STATUSES)}")
        elif num == "0000" and meta.get("status") != "draft":
            errors.append(f"{rel}: placeholder id 'RFC-0000' is only allowed with status 'draft' (rename to the PR number before accepting)")

        if meta.get("tier", "") not in RFC_TIERS:
            errors.append(f"{rel}: tier {meta.get('tier')!r} must be one of {sorted(RFC_TIERS)}")

        if meta.get("area", "") not in RFC_AREAS:
            errors.append(f"{rel}: area {meta.get('area')!r} must be one of {sorted(RFC_AREAS)}")

        for heading in RFC_HEADINGS:
            if heading not in body:
                errors.append(f"{rel}: missing required section {heading!r}")

        if not re.search(r"\*\*AC-1[:*]", body):
            errors.append(f"{rel}: Acceptance Criteria must contain at least '**AC-1:**'")

    return len(files), errors


def main() -> int:
    n_feat, err_feat = check_features()
    n_adr, err_adr = check_adrs()
    n_rfc, err_rfc = check_rfcs()
    errors = err_feat + err_adr + err_rfc
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"check-specs: ok ({n_feat} features, {n_adr} ADRs, {n_rfc} RFCs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

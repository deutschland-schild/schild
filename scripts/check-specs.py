#!/usr/bin/env python3
"""Validate frontmatter, IDs, and required sections for specs/*.md and docs/adr/*.md.

Uses the Python standard library only so it runs anywhere without extra dependencies.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SPEC_STATUSES = {"draft", "accepted", "implemented", "superseded"}
SPEC_TIERS = {"2", "3"}
SPEC_AREAS = {"gateway", "cluster", "lab", "dashboard", "contracts", "process"}
SPEC_HEADINGS = [
    "## 1. Problem & Goal",
    "## 2. Scope & Non-Goals",
    "## 3. Behavior & Interfaces",
    "## 4. Acceptance Criteria",
    "## 5. Security, Privacy & Operations",
    "## 6. Verification & Documentation",
]

ADR_STATUSES = {"accepted", "superseded"}
ADR_HEADINGS = [
    "## Context",
    "## Decision",
    "## Consequences",
]

SKIP_NAMES = {"README.md", "_template.md"}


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


def check_specs() -> list[str]:
    errors: list[str] = []
    specs_dir = ROOT / "specs"
    if not specs_dir.is_dir():
        return ["specs/: directory missing"]
    seen_ids: dict[str, Path] = {}
    files = sorted(p for p in specs_dir.glob("*.md") if p.name not in SKIP_NAMES)
    if not files:
        return ["specs/: expected at least one specification file"]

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

        expected_id = f"SPEC-{num}"
        spec_id = meta.get("id", "")
        if spec_id != expected_id:
            errors.append(f"{rel}: id {spec_id!r} must match filename ({expected_id!r})")
        if spec_id in seen_ids:
            errors.append(f"{rel}: duplicate id {spec_id!r} (already in {seen_ids[spec_id].relative_to(ROOT)})")
        else:
            seen_ids[spec_id] = path

        for req in ("title", "updated", "summary"):
            if not meta.get(req):
                errors.append(f"{rel}: missing required frontmatter field {req!r}")

        if meta.get("updated") and not re.match(r"^\d{4}-\d{2}-\d{2}$", meta["updated"]):
            errors.append(f"{rel}: updated {meta['updated']!r} must use YYYY-MM-DD")

        status = meta.get("status", "")
        if status not in SPEC_STATUSES:
            errors.append(f"{rel}: status {status!r} must be one of {sorted(SPEC_STATUSES)}")

        tier = meta.get("tier", "")
        if tier not in SPEC_TIERS:
            errors.append(f"{rel}: tier {tier!r} must be one of {sorted(SPEC_TIERS)}")

        area = meta.get("area", "")
        if area not in SPEC_AREAS:
            errors.append(f"{rel}: area {area!r} must be one of {sorted(SPEC_AREAS)}")

        for heading in SPEC_HEADINGS:
            if heading not in body:
                errors.append(f"{rel}: missing required section {heading!r}")

        if not re.search(r"\*\*AC-1[:*]", body):
            errors.append(f"{rel}: Acceptance Criteria must contain at least one '**AC-1:**' item")

    return errors


def check_adrs() -> list[str]:
    errors: list[str] = []
    adr_dir = ROOT / "docs" / "adr"
    if not adr_dir.is_dir():
        return ["docs/adr/: directory missing"]
    seen_ids: dict[str, Path] = {}
    files = sorted(p for p in adr_dir.glob("*.md") if p.name not in SKIP_NAMES)
    if not files:
        return ["docs/adr/: expected at least one ADR file"]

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
        adr_id = meta.get("id", "")
        if adr_id != expected_id:
            errors.append(f"{rel}: id {adr_id!r} must match filename ({expected_id!r})")
        if adr_id in seen_ids:
            errors.append(f"{rel}: duplicate id {adr_id!r} (already in {seen_ids[adr_id].relative_to(ROOT)})")
        else:
            seen_ids[adr_id] = path

        for req in ("title", "date", "summary"):
            if not meta.get(req):
                errors.append(f"{rel}: missing required frontmatter field {req!r}")

        if meta.get("date") and not re.match(r"^\d{4}-\d{2}-\d{2}$", meta["date"]):
            errors.append(f"{rel}: date {meta['date']!r} must use YYYY-MM-DD")

        status = meta.get("status", "")
        if status not in ADR_STATUSES:
            errors.append(f"{rel}: status {status!r} must be one of {sorted(ADR_STATUSES)}")

        for heading in ADR_HEADINGS:
            if heading not in body:
                errors.append(f"{rel}: missing required section {heading!r}")

    return errors


def main() -> int:
    errors = check_specs() + check_adrs()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    spec_count = len([p for p in (ROOT / "specs").glob("*.md") if p.name not in SKIP_NAMES])
    adr_count = len([p for p in (ROOT / "docs" / "adr").glob("*.md") if p.name not in SKIP_NAMES])
    print(f"check-specs: ok ({spec_count} specs, {adr_count} ADRs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

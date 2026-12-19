# Engineering Specifications

This directory is the single entry point for new feature specifications in Schild. Every file here is written in **English Markdown** and rendered statically under `/specs` (including automatic Netlify Deploy Previews on spec PRs).

## Why spec-driven?

1. **Align before coding.** Reviewing 150 lines of specification + OpenAPI/schema diffs is 10x faster and more enjoyable than reviewing 3,000 lines of surprise code.
2. **Great context for humans and AI.** An `accepted` spec + `contracts/` gives both human contributors and coding agents an unambiguous target with concrete acceptance criteria (`AC-*`).
3. **Zero drift.** Contracts (`contracts/`) stay machine-checked (`make contracts-test`), user documentation (`docs/gateway/`) stays in sync with shipped behavior, and specs record the exact contract between intent and tests.

## Three risk tiers (no bureaucracy for small fixes)

| Tier | Applies to | Workflow |
| --- | --- | --- |
| **Tier 1** | Bug fixes, doc typos, behavior-preserving refactors | **Direct PR** with a regression test. No spec required. |
| **Tier 2** | New features, API/config/CLI changes, UI workflows | **PR A (Spec):** `specs/NNNN-<slug>.md` (`status: draft` → `accepted`) + contract/UI mock if applicable. **PR B (Impl):** code + `AC-*` tests + `docs/gateway/` update + spec `status: implemented`. |
| **Tier 3** | Wire formats, crypto, auth, trust boundaries, hot path, cluster sync | Like Tier 2, plus an **ADR** in `docs/adr/`, a **Threat Model** section, and an **independent review / negative-test pass** (peer reviewer or fresh-context adversarial review). |

## Lifecycle

```text
draft  ──(Spec PR approved & merged)──▶  accepted  ──(Impl PR merged)──▶  implemented
                                             │
                                             └──(replaced later)──▶  superseded
```

- File naming: `NNNN-short-kebab-slug.md` (e.g. `0002-per-website-rate-limits.md`). IDs are never reused.
- Start from [`_template.md`](_template.md).
- Run `python3 scripts/check-specs.py` locally (also enforced by CI) to validate frontmatter and required sections.
- Every acceptance criterion (`AC-1`, `AC-2`, …) must map to at least one automated test.

## Related directories

- **Architectural invariants & ADRs:** [`docs/adr/`](../docs/adr/README.md) (start with [`0000-baseline-invariants.md`](../docs/adr/0000-baseline-invariants.md))
- **Executable contracts:** [`contracts/`](../contracts/README.md) + [`contract/`](../contract/)
- **German user documentation (shipped features only):** [`docs/gateway/`](../docs/gateway/README.md)
- **Archived legacy MVP specs & D01–D115 decisions:** [`docs/archive/`](../docs/archive/mvp-specs/README.md)

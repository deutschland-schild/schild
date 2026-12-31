# Engineering Specifications (`specs/`)

This directory is the single engineering source of truth for Schild, written in **English Markdown** and rendered statically under `/developers` (alongside `contracts/*.md` at `/developers/contracts`, with automatic Netlify Deploy Previews on spec PRs).

## Engineering views (zero overlap)

| Pillar | Directory | Question it answers | Lifecycle |
| --- | --- | --- | --- |
| **Roadmap** *(Target State)* | [`specs/ROADMAP.md`](ROADMAP.md) | **What are we aiming to build (Now / Next / Later)?** | Single living overview table linking GitHub Issues, RFCs, and Feature Specs |
| **Feature Specs** *(Living Specs)* | [`specs/features/`](features/README.md) | **What does each feature do today?** (behavior, config, APIs, `AC-*`, code map, known gaps) | Living: 1 file per domain, updated in the same PR whenever shipped behavior changes |
| **ADRs** *(Architecture Decisions)* | [`specs/adr/`](adr/README.md) | **Why did we choose this lasting technical constraint?** | Immutable: 1 file per decision (`accepted` → `superseded` when replaced) |
| **RFCs** *(Change Proposals)* | [`specs/rfcs/`](rfcs/README.md) | **What are we building next and how?** | Temporary: `draft` → `accepted` (PR 1) → `implemented` (PR 2 merges outcome into Feature Spec) |

Executable wire/API/config contracts live in [`contracts/`](../contracts/README.md) (`mise run //contract:test:vectors`). Shipped German user documentation lives in [`docs/gateway/`](../docs/gateway/README.md) (`/doku`).

## Standard Operating Procedure (Humans + AI)

### Tier 1 — Bug fixes, typos, behavior-preserving refactors
- **Direct PR** with a regression test (fails without fix, passes with fix). No RFC or ADR needed. Update the affected Feature Spec only if documented behavior was clarified.

### Tier 2 — New features, API/config/CLI changes, UI workflows (2 PRs)
1. **PR 1 (RFC + optional UX prototype):** Open a PR adding `specs/rfcs/NNNN-<slug>.md` (`status: draft`) with concrete acceptance criteria (`AC-1`, `AC-2`, …) and non-goals. For UI features, add mock-mode views/fixtures in `dashboard/` — Netlify Deploy Previews automatically render both `/developers/rfcs/NNNN-...` and clickable UX previews at `/preview/` (gateway mock dashboard, supports `?scenario=default|observe|first-run|group|group-large`) and `/preview/lab/` (Lab Fleet UX prototype). Never commit compiled JS/CSS/font bundles into Git. Review design, UX, and edge cases before writing backend code. Merge with `status: accepted`.
2. **PR 2 (Implementation):**
   - Update `contracts/` + golden vectors first (`mise run //contract:sync && mise run //contract:test:vectors`).
   - Implement code + automated tests covering every `AC-*` from the RFC.
   - Update the affected living spec in `specs/features/` and German user docs in `docs/gateway/` (if user-visible) **in the same PR**.
   - Mark the RFC `status: implemented` (+ PR link).

### Tier 3 — Security, crypto, wire formats, hot path, cluster sync
- Same as Tier 2, plus an **ADR** in `specs/adr/`, a **Threat Model** section in the RFC, and an **independent review / negative-test pass** (peer reviewer or fresh-context adversarial review seeing only Spec + Contracts + Diff).

## Validation

```bash
python3 scripts/check-specs.py
```

Enforced in CI on every pull request.

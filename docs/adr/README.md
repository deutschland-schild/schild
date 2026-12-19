# Architecture Decision Records (ADRs)

One file per lasting architectural decision, written in **English Markdown** and rendered statically under `/specs/adr`.

## When to write an ADR

Write an ADR when a decision changes **long-lived constraints** that future contributors must respect:

- Wire formats, cryptography, trust boundaries, or data-minimization rules
- Hot-path execution, concurrency, storage, or reload architecture
- Cluster/replication consistency models or major dependency choices

Do **not** write an ADR for routine bug fixes, UI copy tweaks, or local implementation details — those belong in commit messages, PR descriptions, or feature specs (`specs/`).

## Rules

- **One file per decision:** `NNNN-short-kebab-slug.md` (e.g. `0001-vertical-feature-slices.md`).
- **Start from [`0000-baseline-invariants.md`](0000-baseline-invariants.md):** summarizes the enduring architectural rules carried forward from the archived v0–v0.6 log (`D01`–`D115`).
- **New decisions start at `ADR-0001`.** Never renumber or reuse an ID. When a decision is replaced, mark its status `superseded` and link the replacement ADR.
- **Template:** copy [`_template.md`](_template.md).
- **Historical lookup:** If you see a `Dxx` ID in code comments, look it up in [`docs/archive/decisions-legacy.md`](../archive/decisions-legacy.md).

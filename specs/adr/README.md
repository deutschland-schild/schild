# Architecture Decision Records (ADRs)

One concise English Markdown file per enduring architectural constraint, rendered statically under `/developers/adr`.

## Rules

- **Write an ADR** when a decision establishes a long-lived constraint (wire formats, cryptography, hot-path guarantees, trust boundaries, storage/cluster models, release hardening).
- **Do not write an ADR** for bug fixes, copy changes, or routine feature details — put those in PRs, RFCs (`specs/rfcs/`), and Feature Specs (`specs/features/`).
- **One numbering sequence, filtered by `scope`:** Keep one sequential ID series (`ADR-0001`, `ADR-0002`, …) and tag each ADR with `scope: cross-cutting | gateway | lab | relay | dashboard` so developers and agents can filter by component on `/developers/adr`. *(Note: `ADR-0013` is reserved for the in-flight Internal Lab & Fleet Server PR #146.)*
- **Immutable history:** Never renumber or reuse an ID. When a decision is replaced, mark its status `superseded` and link the replacement ADR.
- **Template:** Copy [`_template.md`](_template.md) to `NNNN-short-kebab-slug.md` and validate with `python3 scripts/check-specs.py`.

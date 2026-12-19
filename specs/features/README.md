# Living Feature Specifications

This directory holds the **living source of truth** for every implemented (or prototype) feature in Schild, written in **English Markdown** and rendered statically under `/developers/features`.

## Rules

- **One file per feature domain.** Describes the **current shipped behavior on `main`**, never historical build logs.
- **Updated in the same PR as behavior changes.** Whenever an RFC (`specs/rfcs/`) is implemented or a behavior-changing fix lands, update the corresponding feature spec in the same PR.
- **Honest status:**
  - `live`: shipped and active in the released `schild` gateway.
  - `partial`: core capability shipped; documented follow-up scope remains unbuilt (listed explicitly in Section 5).
  - `prototype`: exists in the repository for the test lab only, not shipped in production releases.
- **Template:** [`_template.md`](_template.md). Validated by `python3 scripts/check-specs.py`.

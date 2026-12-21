# Request for Comments (RFCs / Change Proposals)

Every Tier 2 or Tier 3 change starts here as a short **English Markdown proposal** (`NNNN-short-kebab-slug.md`), reviewed and merged as `accepted` **before** implementation begins.

## Lifecycle

```text
draft  ──(RFC PR approved & merged)──▶  accepted  ──(Impl PR merged)──▶  implemented
                                             │
                                             └──(dropped / replaced)──▶  superseded
```

- Copy [`_template.md`](_template.md) and name the file after its zero-padded 4-digit GitHub PR number (`RFC-NNNN`, e.g. `0146-short-kebab-slug.md` for PR #146) so parallel RFC PRs never collide on IDs. (Historical `RFC-0001` keeps its initial number.)
- Once implemented, update the relevant **Living Feature Spec** in [`specs/features/`](../features/README.md) inside the same implementation PR and mark this RFC `status: implemented`.
- Validate with `python3 scripts/check-specs.py`.

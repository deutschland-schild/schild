# Request for Comments (RFCs / Change Proposals)

Every Tier 2 or Tier 3 change starts here as a short **English Markdown proposal** (`NNNN-short-kebab-slug.md`), reviewed and merged as `accepted` **before** implementation begins.

## Lifecycle

```text
draft  ──(RFC PR approved & merged)──▶  accepted  ──(Impl PR merged)──▶  implemented
                                             │
                                             └──(dropped / replaced)──▶  superseded
```

- Copy [`_template.md`](_template.md) and choose the next sequential 4-digit ID (`RFC-NNNN`).
- Once implemented, update the relevant **Living Feature Spec** in [`specs/features/`](../features/README.md) inside the same implementation PR and mark this RFC `status: implemented`.
- Validate with `python3 scripts/check-specs.py`.

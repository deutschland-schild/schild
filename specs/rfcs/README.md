# Request for Comments (RFCs / Change Proposals)

Every Tier 2 or Tier 3 change starts here as a short **English Markdown proposal** (`NNNN-short-kebab-slug.md`), reviewed and merged as `accepted` **before** implementation begins.

## Numbering (PR Number = RFC Number)

To eliminate duplicate RFC numbers across parallel pull requests without coordination:

1. Copy [`_template.md`](_template.md) as `specs/rfcs/0000-<short-kebab-slug>.md` with `id: RFC-0000` and `status: draft`.
2. Open the RFC pull request on GitHub to obtain its unique PR number (for example, `#161`).
3. Rename the file to the zero-padded 4-digit PR number (`specs/rfcs/0161-<short-kebab-slug>.md`), set `id: RFC-0161` and `pr: "#161"`, and push the update to the PR branch.
4. `scripts/check-specs.py` rejects `RFC-0000` for any status other than `draft`, so no placeholder ID can be merged as `accepted` or `implemented`.

Historical sequential IDs (`RFC-0001`, `RFC-0002`) remain valid.

## Lifecycle

```text
draft (RFC-0000 -> RFC-NNNN) ──(RFC PR approved & merged)──▶ accepted ──(Impl PR merged)──▶ implemented
                                                                 │
                                                                 └──(dropped / replaced)──▶ superseded
```

- Once implemented, update the relevant **Living Feature Spec** in [`specs/features/`](../features/README.md) inside the same implementation PR and mark this RFC `status: implemented`.
- Validate with `python3 scripts/check-specs.py`.

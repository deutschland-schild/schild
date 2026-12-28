# Request for Comments (RFCs / Change Proposals)

Every Tier 2 or Tier 3 change starts here as a short **English Markdown proposal** (`NNNN-short-kebab-slug.md`), reviewed and merged as `accepted` **before** implementation begins.

## Lifecycle

```text
draft  ──(RFC PR approved & merged)──▶  accepted  ──(Impl PR merged)──▶  implemented
                                             │
                                             └──(dropped / replaced)──▶  superseded
```

- Copy [`_template.md`](_template.md) and use the number of its GitHub issue as the 4-digit ID: issue #182 is `RFC-0182`. Put the issue into the field `issue`. Without an issue, ask the maintainer for the number.
- Once implemented, update the relevant **Living Feature Spec** in [`specs/features/`](../features/README.md) inside the same implementation PR and mark this RFC `status: implemented`.
- Validate with `python3 scripts/check-specs.py`.

## How to write one

**Order**

- Start with a small example, usually a Caddyfile, and what goes wrong with it.
- **"In the code" comes right after the problem, with the folder tree first.** Then what is new and what exists already, who calls whom, and the APIs as short sketches.
- Whatever the maintainer has to decide stands in front and fits on two screens. The details come after that.
- Nothing stands there twice. Formats and limits belong into the contract, the RFC links to it.
- For alternatives and costs one or two sentences each are enough.

**Text**

- Write rules as if / then / else or as a list. One thought per sentence.
- Use everyday words: "the value that applies", not "what is in force".
- Explain a term, the number of a decision (D32) or another RFC in half a sentence, or leave it out.
- Say what is shown, sent or stored with a real value: `waf.crs.mode`, `30d`.
- For a number ("every 5 s") say why it is that number, and whether it is new.

**Design**

- Put the whole feature into one module first. For each part outside of it, say why it cannot lie inside.
- List what exists already and is used, and what is new. New is the exception.
- An interface belongs to the module that asks for it, as in `dashboard.ProvidesDashboardEndpoints`.
- For each new public name, say who uses it and what is missing without it. If that is little, drop the name.
- For a field, say its format, list the values of an enum, and choose a name that explains itself: `hidden_digest`, not `digest`.
- Rules 10 to 17 of [AGENTS.md](../../AGENTS.md) hold for the design too: new modules, new APIs, deviations, `any`.

**Before you show it**

- Read it as somebody who sees it for the first time. Where they would ask "what is this?" or "why?", answer it in the text.
- Shorten it. Ask of each paragraph what the reader would do differently without it.
- Check in the code that what the RFC calls existing does exist. Say what you have not checked.

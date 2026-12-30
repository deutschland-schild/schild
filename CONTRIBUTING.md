# Contributing

Thanks for helping. Deutschland-Schild is an alpha, so large changes can overlap with work in progress. Open an issue before you start on one.

By taking part you accept the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Repository

| Path | Content |
| --- | --- |
| `gateway/` | Schild Gateway (`schild`) |
| `lab/`, `relay/` | Schild Lab and Relay (planned, test lab only) |
| `dashboard/` | Gateway and lab dashboards (Vue, pnpm) |
| `specs/` | Engineering specs (English Markdown, rendered statically under `/developers`): living `features/`, `adr/`, and change `rfcs/` |
| `contract/`, `contracts/` | Contracts: Go library; schemas, OpenAPI, golden vectors |
| `tests/` | System-level tests: test lab, adversaries, local run results (unit tests stay next to the code) |
| `docs/` | Gateway docs, concept, brand, personas (German) and ops (`docs/ops/`) |
| `site/` | Website (Nuxt static), renders `docs/` under `/doku` and `specs/{features,adr,rfcs}` + `contracts/*.md` under `/developers` |
| `skills/` | Agent skills |

[AGENTS.md](AGENTS.md) holds the binding rules for humans and agents. Folder rules are in [docs/AGENTS.md](docs/AGENTS.md) and [DEVELOPMENT.md](DEVELOPMENT.md#rules-for-agents).

## Set up and test

You need [mise](https://mise.jdx.dev): it installs Go, Node.js, pnpm and Python in the versions of `mise.toml` (`mise trust && mise install`). `mise tasks --all` lists every command.

```bash
mise run check:specs              # validate specs/{features,adr,rfcs}/*.md frontmatter & structure
mise run //contract:test:vectors  # Go and Python agree on every contract vector
mise run test                     # all Go modules and contract tests
mise run //dashboard:check        # dashboards

mise run //site:build             # website & /developers hub
```

The hooks in `.githooks` run a leak check before each commit:

```bash
git config core.hooksPath .githooks
```

## Rules for changes

- **Spec-driven & contracts first.** Non-trivial features (Tier 2/3) start with a concise English RFC PR in [`specs/rfcs/`](specs/rfcs/README.md) (`draft → accepted`) before implementation. PRs changing shipped behaviour update the matching living Feature Spec in [`specs/features/`](specs/features/README.md). Interface changes update `contracts/` first and keep `mise run //contract:test:vectors` green.
- **Independent verification.** Builders do not measure their own work: keep evaluators apart from the code they judge, and run an independent peer or fresh-context adversarial review on Tier 3 changes.
- **Language.** Code, identifiers, comments, commands, flags, config keys, and `specs/` (`features/`, `adr/`, `rfcs/`) are **English**. UI, website, and user docs (`docs/gateway/`, `docs/concept/`, `docs/brand/`, `docs/stories/`) are **German in du-form**.
- **Public copy.** Apply [skills/humanizer](skills/humanizer/SCHILD.md) and the wording rules in `AGENTS.md`. Claims need a demo or a measurement behind them.
- **Attack tools** run only against your own containers on internal Docker networks.
- **No secrets** and no personal data in commits, fixtures, issues or logs.
- **AI assistance is welcome.** You stay responsible for every line you submit, and you must understand it.

## Pull requests

Keep a pull request to one topic, describe the why, and link the issue. Tests must pass.

New functionality and bug fixes come with automated tests: a test that fails without the change and passes with it, next to the code (Go `_test.go`, dashboard `test/` and `e2e/`) or, for behaviour across components, in `tests/`. A pull request without a test says why, for example a change to copy or docs only.

Every commit needs a sign-off under the [Developer Certificate of Origin](https://developercertificate.org/). It states that you may submit the change under this project's license:

```bash
git commit -s -m "Short description"
```

With `git config core.hooksPath .githooks` the hook `commit-msg` refuses a commit without it, so a missing sign-off shows before the pull request does.

## License

Contributions to code and documentation are accepted under the [MIT License](LICENSE).

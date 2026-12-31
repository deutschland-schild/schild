# Development

How the code of Deutschland-Schild is built and tested. The Schild Gateway (`gateway/`, binary `schild`) is released as an alpha; lab and relay (`lab/`, `relay/`) are planned parts that run in the test lab only.

```sh
mise run //gateway:test         # go vet and the gateway's tests
mise run //gateway:dev          # local, with TEST ONLY keys: proxy on 127.0.0.1:8080 in front of an app on 127.0.0.1:8081
mise run //gateway:image:build  # image schild:dev (dev build, dashboard built in the image) with the geo test fixture, no download
mise run demo                   # live demo without Docker: made-up websites, visitors and attacks, dashboard on 127.0.0.1:8488
mise run test                   # contracts and every Go module, in short mode (as in CI)
mise run test:commit            # the same for the last commit, in a clean copy: what CI will see
mise run check:vet              # every Go module compiles, tests too: run it after a change in contract/
mise run //dashboard:check      # dashboards: typecheck, lint, tests, build
mise run //site:dev             # website on http://localhost:3000
```

Installing a released gateway is described for users in [docs/gateway/00-installieren.md](docs/gateway/00-installieren.md) (German). Acceptance criteria and test scenarios (German): [docs/concept/23-verifikation.md](docs/concept/23-verifikation.md), [docs/concept/14-testkonzept.md](docs/concept/14-testkonzept.md). How the prototype got here: [History](#history-stages-of-the-prototype).

## First PR in 5 minutes (no Docker required)

Most bug fixes and feature changes need no Docker testlab:

```sh
mise run //gateway:test:unit      # fast Go unit tests across the packages of the gateway and the architecture tests of gateway/, without whole gateways (< 15 s)
cd gateway && go test .           # architecture, shape & quality guardrails (quality budgets: 0/0/0)
mise run //contract:test:vectors  # verify 2,520+ Go <-> Python contract vectors
mise run //dashboard:check        # dashboard typecheck, lint, unit tests, build
mise run check:specs              # validate specs/ frontmatter & structure
```

### Navigating `gateway/`

`gateway/` is laid out by what a package is for: a core that is mechanism only, and features that a build can leave out. `core/` and `feature/` hold what a module of a third party can import; the code of a feature lies in its `internal/`, and what tests of others need of it in `<name>test/`. The import boundaries are enforced by [gateway/arch_test.go](gateway/arch_test.go), the shape of a feature by [gateway/feature_shape_test.go](gateway/feature_shape_test.go):

| Layer | Path | Responsibility |
| --- | --- | --- |
| Contracts between modules | `gateway/core/modules` | What the core and the modules know of each other |
| Request gate | `gateway/feature/hot_path/internal/request_path` | Checks each HTTP request in a fixed order |
| Core | `gateway/internal/core/*` | Runs a gateway, whatever its modules do: the steps of a module, reloads, listeners. Below it `caddy_config`, `caddymodule`, `gateway_of_config`, `host_commands`; the public part is `gateway/core/*` with `command_line`, `modules`, `state_pool`. It imports no feature |
| What decides about a request | `gateway/feature/*` | `accesslock`, `allowlist`, `behaviour`, `blocked_addresses`, `crawlers`, `humancheck`, `waf` (with `ruleset`), `waf_crowdsec`: of each other they import the contract only |
| What others are built on | `gateway/feature/*` | `storage` (`schild.db`, with `store`), `events`, `audit_log`, `metrics`, `jobs` |
| Knowledge and reports | `gateway/feature/*` | `bots`, `certificates`, `geo`, `monitoring` (with `reqring`), `server_check` (with `host_check`, `host_agent`, `host_cli`, `host_setup`), `export`, `released_clients`, `dynamic_routes` |
| Commands only | `gateway/feature/*` | `preflight`, `setup_wizard`, `status_command` |
| Management APIs | `gateway/feature/*` | `dashboard` (`/api/v0`, with the embedded UI in `webui`), `agent_api` (`/agent/v0`), `integration_api`: each on its own listener |
| Libraries | `gateway/internal/lib/*` | Know neither the gateway nor a feature: `background_loops`, `blockpage`, `body_temp`, `buildinfo`, `clientip`, `config_defaults`, `decide`, `listenaddr`, `own_listener`, `pagekit`, `passhash`, `pathtpl`, `php_form`, `problem`, `process_log`, `ratelog`, `redact`, `tlslisten`, `uaclass`, `useragent` |
| Host | `gateway/internal/host/*` | What runs outside the gateway: `nftfw`, `logcheck`, `failopen` |
| Cluster | `gateway/feature/cluster` | The group of gateways: what it shares, peers and signed changes in the background |

Start with [gateway/AGENTS.md](gateway/AGENTS.md) (10-second module map & invariants), [gateway/ARCHITECTURE.md](gateway/ARCHITECTURE.md) (design rationale, and an overview of everything a module can do), and [gateway/CODING_GUIDELINES.md](gateway/CODING_GUIDELINES.md) (practical coding rules).

## Quickstart (local, Docker)

Needs Docker and [mise](https://mise.jdx.dev). `mise trust && mise install` installs Go, Node, pnpm, Python and jq in the versions of `mise.toml`, and a task makes the Python environment `.venv` when it needs it. `mise tasks --all` lists every task; how they are built: [contracts/conventions.md](contracts/conventions.md), section 10. Everything runs on internal Docker networks; only the gateway publishes the dashboards on `127.0.0.1`.

```sh
mise run //contract:test:vectors                             # contracts v0.6: Go and Python agree on every golden vector
mise run test                                                # contracts + go vet/test of every module + gateway/lab/relay tests, in short mode (as in CI)
mise run test --full                                         # the same with the load and performance tests (10k burst, fan-out, floods); needs a quiet machine
mise run //dashboard:check && mise run //dashboard:test:e2e  # dashboards: typecheck, lint, unit, build, e2e (mock mode)
mise run //tests/adversaries:test                            # MVP-07 adversary suite alone (also part of mise run test)
mise run //tests/testlab:selftest                            # evaluator self-test: every planted fault must be detected
mise run //tests/testlab:compose-config                      # compose files of t0, t1 and t0+traffic are valid
mise run //dashboard:build                                   # build both dashboards and copy them into the Go embed dirs: for go run, mise run //gateway:dev, mise run build
                                                             # and the schild-lab image (the schild image builds its dashboard itself)
BUILDX_BUILDER=desktop-linux mise run images                 # schild, schild-lab, schild-relay, schild-testlab, schild-testlab-app-vm, schild-traffic, schild-adversary (:dev)
mise run //tests/testlab:readonly-proof                      # MVP-11: schild check (root and nobody) in a disposable app VM changes nothing but its report dir
mise run //tests/testlab:check-install                       # D100: schild check install under systemd on six distributions, gateway as container and as service

mise run //tests/testlab:up t0                               # TEST ONLY secrets, lab users, the stack; waits until healthy
mise run //tests/testlab:smoke t0                            # gateway end-to-end proof (lab chain skipped, D72) + evaluator + browser check
mise run //tests/testlab:t12                                 # T12 fail-open live (front proxy, schild killed / dead / hung) on the running t0
mise run //tests/testlab:down t0                             # removes containers, networks and volumes

mise run //tests/testlab:up t1                               # 2 sites (observe / autoblock); 4 labs and 2 relays for the lab side,
                                                             # plus the MVP-11 agent lab (gateway host check, 3 app VMs; SCHILD_AGENTS=0 leaves it out)
mise run //tests/testlab:smoke t1                            # incl. agent steps: enrolment, delivery, replay, unknown/revoked keys, gateway down, canaries
node tests/testlab/scripts/server-page-check.mjs             # MVP-11 Server page against the real backend (after the t1 smoke), tests/results/ux/spec11/real/
mise run //tests/testlab:down t1
```

- `BUILDX_BUILDER=desktop-linux`: the images must land in the local image store. If your default buildx builder is the `docker` driver, leave it out. `mise run images` and `mise run //gateway:image:build` build `schild:dev` as a dev build (test keys and the test profile allowed, label `de.deutschland-schild.build` starting with `dev`, never published) with the TEST ONLY geo fixture (no download); `--geo dbip` downloads DB-IP Lite, `--release` makes a local release build. The gateway image builds its dashboard in a Node stage, so it needs no `mise run //dashboard:build`. Published images and tarballs come from [.github/workflows/release.yml](.github/workflows/release.yml) only ([docs/ops/release.md](docs/ops/release.md)).
- Dashboards while a stack is up (t0): gateway `http://127.0.0.1:18788` (user admin), labs `http://127.0.0.1:18789`, `:18790`, `:18791` (users `carol`, `alice`, `bob`). t1: gateways `:28788`, `:28798`, labs `:28789` to `:28792`. TEST ONLY password: `$SMOKE_PASSWORD`, default `schild-testlab-passwort`; the gateway's first password is set by `mise run //tests/testlab:smoke` with the one-time setup code from the schild log.
- Preflight (D24): `schild`, `schild-lab` and `schild-relay` refuse to start with test keys, key ids starting with `test` or the test lab CA. The test lab compose files, `lab/dev`, the UI dev scripts and `mise run //gateway:dev` set `SCHILD_ALLOW_TEST_KEYS=1`; anything you start by hand against the TEST ONLY keys needs it too. Never set it in production. `schild preflight`, `schild-lab preflight` and `schild-relay preflight` only print the check.
- Server check and agents ([FEAT-16](specs/features/audit-log-and-server-check.md)): `schild check` runs on the gateway host, the separate binary `schild-agent enrol|init|run` on app VMs (no proxy, WAF or dashboard; not part of the first gateway version: the gateway refuses `server_check.agents`, the image carries it only with `--agent`, `mise run //gateway:build:agent` builds it alone); contract [contracts/host-check.md](contracts/host-check.md), commands and rights [gateway/README.md](gateway/README.md), systemd units [docs/ops/systemd/](docs/ops/systemd/). Agent results of the t1 smoke: `tests/results/runs/smoke-t1/agents.json`; read-only proof: `tests/results/runs/readonly-proof/`.
- Ops tools: `schild logcheck` (access logs against the hard limits before installing). The lab and relay keep their own tools (`schild-lab export d2`, `schild-lab keygen`, `schild-relay keygen`).
- Reports: `tests/results/runs/smoke-<profile>/smoke.json` (every step with evidence and timings), `eval/MVP-05.json` (evaluator on the gateways' NDJSON event exports and ground truth), `browser/` (screenshots, `browser-check.json`). `tests/results/runs/` is gitignored.
- What `mise run //tests/testlab:smoke` checks and how the stacks are wired: [tests/testlab/README.md](tests/testlab/README.md). Co-signing protocol, peer requests and the RFC 6962 log root: [contracts/cosign.md](contracts/cosign.md).

## History: stages of the prototype

The prototype was built in stages: interfaces first, then every component as a Docker image, validated locally in the Schild test lab, then the same images live on the initiator's own projects in observe mode.

Status: stage 1 contracts frozen as `v0` and extended by backwards-compatible addenda `v0.1`–`v0.6` (co-signing, server check & agent, behaviour & rate limits, request ring/bots/geo/websites/waiting page/body limits/access lock/crawler policy, rule repositories). Stage 2: the images `schild`, `schild-lab`, `schild-relay` and the test lab are built; the whole loop (traffic, local events, signals, labs, proposal, human approval, co-signed bundle, relays, clients, emergency stop) ran end to end in the test lab profiles t0 and t1. Per [ADR-0004](specs/adr/0004-unified-rule-repositories.md), the standalone gateway release has no federated network features enabled: it sends no signals, takes no rule bundles or withdrawals and talks to no lab or relay ([FEAT-17](specs/features/federated-network-prototype.md)). `mise run //tests/testlab:smoke` proves the gateway on its own and reports the lab chain as skipped; labs and relays still run in the stacks for their own checks.

| Stage | Output | Gate |
| --- | --- | --- |
| 1 – Contracts | `contracts/` schemas + golden test vectors | reviewed and frozen as `v0` |
| 2 – Local build and validation | images `schild`, `schild-lab`, `schild-relay` + test lab | hypotheses M1–M7 pass (or decided) |
| 3 – Live on own projects | same image digests, observe mode, 4–6 weeks | hypotheses D1–D3 measured, no incident |
| 4 – Review | report, concept updates | go/no-go for the alpha |

Operating the gateway (German): [docs/gateway/00-installieren.md](docs/gateway/00-installieren.md) and [docs/gateway/02-betrieb.md](docs/gateway/02-betrieb.md). The runbooks of the prototype (stage 3, first own server) are not part of this repository.

## Website

`site/` is a Nuxt site, generated statically (`cd site && npm run generate`, output in `site/.output/public`). Netlify builds it on every push to `main` (`netlify.toml`): **a push to `main` is live.** With Docker instead of a local Node: `docker compose --profile site up -d` in the repository root serves the dev site on http://localhost:3000. The release shown on the site (version, date, repository URLs) lives in one file, `site/app/utils/release.ts`.

Editing copy in the browser (only under `npm run dev`): Alt+click (Mac: Option+click) on a text makes that text node editable, Enter saves, Esc cancels. The change is written to the source file the text comes from (`site/app/**/*.vue|ts` or the published Markdown in `docs/concept`, `docs/brand`, `docs/stories`). It only saves when the text occurs exactly once; markup, attributes and texts assembled at run time have to be changed in the editor. The module `site/modules/inline-edit` registers nothing outside `nuxt dev`, accepts only local POST requests and never writes outside `site/app` and those three docs folders. Switch it off with `INLINE_EDIT=0 npm run dev`.

## Specs & Architecture Decisions

All engineering specifications live in English Markdown under `specs/` and `contracts/*.md` and are rendered statically under `/developers` (not indexed by search engines; automatic Netlify Deploy Previews on spec and dashboard PRs, including live clickable UX previews at `/preview/` and `/preview/lab/`):

- **[specs/ROADMAP.md](specs/ROADMAP.md):** High-level target-state roadmap (Now / Next / Later), rendered at `/developers/roadmap`.
- **[specs/features/](specs/features/README.md):** Code-verified living Feature Specs (`FEAT-01`–`FEAT-17`) describing shipped capabilities on `main`. Updated in the same PR whenever behavior changes.
- **[specs/adr/](specs/adr/README.md):** Architecture Decision Records (`ADR-0001+`), one file per enduring architectural constraint, tagged by component `scope`.
- **[specs/rfcs/](specs/rfcs/README.md):** Spec-first change proposals (`RFC-NNNN`) following our three-tier workflow (`draft → accepted → implemented`). Start from [`specs/rfcs/_template.md`](specs/rfcs/_template.md).

Validate all three collections locally with:

```sh
mise run check:specs
```

## Layout

```text
mise.toml, mise/tasks/  tools with their versions, and the root tasks; each folder has its own mise.toml and mise/tasks/
go.work                Go workspace: contract gateway lab relay tests/adversaries tests/testlab
gateway/               Schild Gateway: schild (and schild-agent); see gateway/AGENTS.md for the internal/ layers
lab/  relay/           Schild Lab and Relay (planned parts, test lab only)
dashboard/             pnpm workspace with both dashboards, embedded by mise run //dashboard:build (the schild image builds its own)
specs/                 English engineering specs, rendered statically under /developers
  ROADMAP.md           target-state roadmap (Now / Next / Later)
  features/            code-verified living Feature Specs (FEAT-01..FEAT-17)
  adr/                 Architecture Decision Records (ADR-0001+)
  rfcs/                spec-first change proposals (RFC-0001+)
contracts/             schemas, docs, golden vectors, test keys, OpenAPI
  conventions.md       ownership, images, ports, env vars, subnets, results, UI embedding
  envelope.md auth.md signal.md seclang-subset.md stream.md cosign.md
  *.schema.json        envelope, signal, feedback, ack, submission, checkpoint,
                       rule-bundle, withdrawal, stream, events, results
  config/              settings of the gateway with their scope; lab.yaml schema + example
  api/                 client-dashboard and lab-dashboard OpenAPI 3.1 + fixtures
  vectors/             >= 5 valid and >= 10 invalid vectors per contract
  testkeys/            TEST ONLY keys (refused by release builds)
  tools/crosscheck.py  independent Python implementation of all checks
contract/              Go module: types, schema validation, DSSE, verifiers,
                       SecLang subset, stream, events, config, auth, transport
tests/                 system-level tests (unit tests stay next to the code)
  testlab/             test lab: compose stacks, evaluator, traffic
  adversaries/         red team suite
  results/             local gitignored measurement run outputs (runs/)
docs/ops/              runbooks (German), ops log format, systemd units
```

Commands: `mise run //contract:test:vectors` (stage 1 gate), `mise run test` (short mode), `mise run test --full`, `mise run build`, `mise run //dashboard:build`, `mise run images`, `mise run //tests/testlab:up t0|t1`, `mise run //tests/testlab:smoke t0|t1`, `mise run //tests/testlab:down t0|t1`, `mise run //tests/testlab:eval MVP-0x` (registered specs: MVP-01, 05, 06, 07), `mise run //tests/testlab:selftest`. Details: [contracts/conventions.md](contracts/conventions.md).

## Documentation curation status

So contributors can tell at a glance which developer docs have been verified against the current codebase vs. not yet reviewed by a human, we track manual curation status here (without adding extra frontmatter keys to `docs/`, which `site/content.config.ts` validates strictly):

| Document / Area | Manually curated | Last verified | Notes |
| --- | --- | --- | --- |
| [AGENTS.md](AGENTS.md) | yes | 2026-12-20 | Repo-wide rules & commands |
| [DEVELOPMENT.md](DEVELOPMENT.md) | partial | 2026-12-20 | Onboarding, monorepo layout; the `gateway/internal/` map of 2026-12-24 is open for human review |
| [gateway/AGENTS.md](gateway/AGENTS.md) | partial | 2026-12-20 | Layer map and decision table of 2026-12-24 are open for human review |
| [gateway/CODING_GUIDELINES.md](gateway/CODING_GUIDELINES.md) | partial | 2026-12-20 | Sections 2 and 6 to 8 of 2026-12-24 are open for human review; parts enforced by `arch_test.go` and `feature_shape_test.go` |
| [gateway/ARCHITECTURE.md](gateway/ARCHITECTURE.md) | partial | 2026-12-20 | Rewritten on 2026-12-24, open for human review; the overview in section 4 is checked by `module_interfaces_test.go` |
| [gateway/README.md](gateway/README.md) | partial | 2026-12-20 | Paths & spec IDs updated; long reference sections not line-reviewed |
| [specs/features/](specs/features/README.md) & [specs/adr/](specs/adr/README.md) | partial | 2026-12-20 | `gateway/internal/` code paths verified against disk; prose open for review |
| [docs/gateway/](docs/gateway/README.md) & [docs/concept/](docs/concept/README.md) | unreviewed | — | Public German `/doku` chapters; review tracked separately (see [docs/AGENTS.md](docs/AGENTS.md)) |

When you review or rewrite a doc, update its row above (only mark `yes` after a human has read and verified it).

## Rules for agents

1. **Spec-driven & contracts first:** Tier 2/3 changes start with an agreed English RFC in `specs/rfcs/` ([specs/README.md](specs/README.md)) and update `contracts/` before component code. PRs changing shipped behaviour update the matching `specs/features/*.md` in the same PR.
2. **Respect architectural constraints:** Check [`specs/adr/`](specs/adr/README.md) before proposing architectural changes.
3. **Independent verification:** Builders do not measure their own work. Keep evaluators apart from the code they judge, and run a peer or fresh-context adversarial review on Tier 3 changes.
4. **Reproducible measurements:** Every system measurement runs with one command, a fixed seed, and pinned images.
5. **Humans decide:** Humans make final calls on security boundaries, kill criteria, and releases.
6. **Language:** Code, identifiers, comments, payloads, and `specs/` (`features/`, `adr/`, `rfcs/`) in English; user UI and `docs/gateway/` in German (du-form).
7. **Safe attack testing:** Attack tools run only against own containers on internal Docker networks without a route to the outside.

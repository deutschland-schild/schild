# Gateway Architecture

How `gateway/internal/` is put together, why the boundaries are where they
are, and what the automated checks enforce. For the rules behind it, see
[CODING_GUIDELINES.md](CODING_GUIDELINES.md). For the day-to-day module map
and fast feedback loop, start at [AGENTS.md](AGENTS.md).

## 1. The five layers

`gateway/internal/` is laid out in layers. Imports only point downwards
(towards `verdict` and the standard library), never back up the stack:

| Layer | Packages | Role |
| --- | --- | --- |
| Verdict core | `verdict` | Shared hot-path interfaces: `Stage`, `Observer`, `Chain`, `Request`, `Verdict`. No internal imports at all |
| Hot path | `hotpath/*` | Everything on the request path: Caddy module (`caddymod`), Coraza engine (`waf`), decision (`decide`), client attribution (`clientip`), connection limits (`connlimit`), geo lookup (`geo`), pages (`blockpage`, `waitpage`, `pagekit`), fail-open reference proxy (`failopen`) |
| Features | `feature/*` | Self-contained protections wired into the gate: `accesslock`, `allowlist`, `behaviour`, `blockrules`, `crawlers`, `humancheck` |
| Management | `management/*` | Operator APIs on their own listeners: dashboard (`/api/v0`), agent API (`agentapi`, `/agent/v0`), integration API (`integrationapi`) |
| Host / platform | `host/*`, `platform/*` | Host-side tooling (`hostagent`, `hostcheck`, `hostcli`, `hosts`, `hostsetup`, `nftfw`) and small shared utilities (`diskbudget`, `memlimit`, `metrics`, `passhash`, `pathtpl`, `portalkeys`, `ratelog`, `redact`, `stats`, `testport`) |

`internal/gate` is the request path proper: it drives one HTTP request through
attribution, limits, the timed WAF phases, the decision and the hand-over to
the reverse proxy. `internal/app` is the **explicit wiring root**: it loads
configuration, opens local storage, constructs every component and runs the
background loops. Caddy starts it: `caddyplugin` holds the app module `schild`,
which checks a config in `Provision`, starts `internal/app` in `Start`, keeps it
across reloads in a pool keyed by the data directory, and hands the gate to the
other Caddy modules. The `schild` binary is Caddy's command line with this
module compiled in. Nothing in `feature/*` imports
`internal/app`; features are handed to the wiring root, never the other way
round.

Other packages are supporting libraries: `store` (SQLite), `cluster`,
`auditlog`, `eventlog`, `ruleset`, `hub`, `jobs`, `monitoring`, `reqring`,
`sites`, `bots`, `control`, `ingressfile`, `agent` and the tooling under
`tools/`.

## 2. How a request travels

Caddy terminates HTTP and calls the module `http.handlers.schild`
(`hotpath/caddymod`), which got the one `gate.Gate` from the app module `schild`
when Caddy provisioned the config.
Inside `Gate.Serve` the request moves through these stages:

1. **start** — health endpoints, re-check bookkeeping, client attribution
   (`clientip`) and the request info struct.
2. **guardStop** — the stages before any WAF work: hard limits, connection
   and body guards, the access lock, host checks and the crawler policy.
3. **allowBypass** — an allowlist level may skip the WAF entirely.
4. **evaluate** — the two timed Coraza phases through `EvalLimits`: bounded
   slots (`MaxConcurrent`, `MaxHeavy`), a per-client share, a memory budget
   and an evaluation timeout. No slot within the wait is a 503, never a pass.
5. **decideRequest** — `hotpath/decide` turns the matched rule ids into an
   outcome (observe, challenge, block) and stop policies write the block page.
6. **handover** — the body hand-over and forwarding to `next`.

Every stage reads compiled state from atomic pointers. A rule swap builds a
new immutable instance in the background and swaps it atomically; a request
in flight keeps the instance it started with and is never dropped.

## 3. Lifecycle interfaces (no `init()` magic)

Caddy registers modules with `init()`. Schild does not: in `internal/app`,
`internal/feature/*` and `internal/verdict` a bare `func init()` is forbidden,
so a dependency is always traceable with "Go to Definition". The wiring root
constructs components and registers them explicitly in `App.New` through
these interfaces (`internal/app/lifecycle.go`):

- `Component` — `Name() string`, the base of everything registered.
- `LoopRunner` — `Run(ctx context.Context)`: a long-lived background loop.
  `App` starts it through `goLoop`, which recovers a panic, logs the stack and
  restarts the loop after a pause; shutdown is context cancellation.
- `Starter` — `Start(ctx context.Context)`: a component that spawns its own
  background work and returns immediately.
- `Reloadable` — `Apply(ctx, cfg)`: reacts to runtime configuration in the
  order **build new → validate → swap → cleanup**. Long-lived counters and
  learning state live outside the reloadable snapshot.
- `Cleaner` — `Cleanup() error`: releases resources at shutdown, in reverse
  registration order; one error is logged and does not stop the others.
- `Route` — `{Pattern, Handler}`: a feature exposes management endpoints by
  returning routes (inspired by Caddy's admin routes) instead of importing
  `management/dashboard` or `management/agentapi`.

`caddymod` and `caddyplugin` keep the Caddy-style `init()` calls because they only register
Caddy modules with Caddy itself, never gateway components.

## 4. Hot-path discipline

- **Zero allocation where it counts.** One `verdict.Request` per request,
  reused structs, and compiled lookup tables (one byte per crawler bot id, the
  WAF instance pointer) read through `atomic.Pointer`. A policy or rule change
  is a compile-once, swap-once operation in the background, not a per-request
  compile.
- **No `time.Sleep`.** Timeouts come from `context.Context` and `EvalLimits`
  (slot wait, budget, cancellation); periodic work uses tickers in background
  loops (`tick`, `every`), never a sleep on the request path.
- **No `fmt.Print*`.** Structured `log/slog` loggers are passed in at
  construction time.
- **Never make the request wait on storage.** SQLite writes, incidents,
  events and audit entries are handed to background writers with non-blocking
  sends; a failed evaluation is answered 503, never passed uninspected.
- **Fail closed on the request path, fail open never on a timeout.**

## 5. What the tests enforce

`go test .` in `gateway/` runs two root test files against the source tree;
`make gateway-test` runs them together with the rest of the module.

[arch_test.go](arch_test.go) parses every non-test Go file under
`internal/` and enforces:

- **Import boundaries** (`TestArchitectureImportBoundaries`): `verdict` has
  zero internal imports; `feature/A` never imports `internal/app` or
  `feature/B`; `hotpath/*` never imports `store` or `management/*`;
  `management/*` never imports `feature/*` (management reaches features
  only through consumer-side interfaces and DTOs wired in `internal/app`;
  `legacyManagementFeatureImports` is empty and stays empty).
- **No `init()`** in `app`, `feature/*` or `verdict`
  (`TestNoInitInFeaturesOrApp`).
- **No `fmt.Print*`** in `gate`, `verdict` or `feature/*`
  (`TestNoFmtPrintInFeaturesOrGate`).
- **No `time.Sleep`** in `verdict` or `feature/*`
  (`TestNoTimeSleepOnHotPath`).

[quality_test.go](quality_test.go) computes a scorecard (largest files,
cyclomatic complexity, internal fan-out) and ratchets it:

- **`TestCodeQualityRatchet`** — strict limits for `internal/verdict`
  (complexity ≤ 15, function length ≤ 80 lines) and global budgets locked at
  `0 / 0 / 0`: 0 files over 700 lines, 0 functions over 150 lines and 0
  functions with cyclomatic complexity above 25. Never raise them.
- **`TestCodeQualityReport`** prints the scorecard for reviewers
  (`go test -v -run TestCodeQualityReport .`).

## 6. Developer feedback loops

```sh
make help             # every target, with a one-line description
make gateway-unit     # fast unit tests: go test -short on all internal/... except internal/app (< 15 s)
make gateway-test     # vet (dev and release tags) + the full suite, internal/app split across processes
make test             # contracts + every Go module + component tests (short mode)
```

`gateway-unit` skips `internal/app` on purpose: those tests start real
gateways and measure time windows, so they run in `gateway-test` as
`APP_TEST_PROCS` processes (see [component.mk](component.mk)). Use
`gateway-unit` while editing, `gateway-test` before a commit.

## 7. Where to look first

| Topic | File |
| --- | --- |
| Rules for contributors | [CODING_GUIDELINES.md](CODING_GUIDELINES.md) |
| Request pipeline | [internal/gate/gate.go](internal/gate/gate.go) |
| Shared hot-path contracts | [internal/verdict/verdict.go](internal/verdict/verdict.go) |
| Lifecycle interfaces | [internal/app/lifecycle.go](internal/app/lifecycle.go) |
| Wiring root | [internal/app/doc.go](internal/app/doc.go) |
| Caddy module and ingress | [internal/hotpath/caddymod/caddymod.go](internal/hotpath/caddymod/caddymod.go) |
| WAF engine and rule sets | [internal/hotpath/waf/waf.go](internal/hotpath/waf/waf.go) |
| One feature, start to finish | [internal/feature/crawlers/crawlers.go](internal/feature/crawlers/crawlers.go) |
| Boundaries and ratchets | [arch_test.go](arch_test.go), [quality_test.go](quality_test.go) |

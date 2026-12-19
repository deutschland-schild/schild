# Refactoring Plan: Untangling `gateway/internal/app`

Status: **Proposal (design only — no code changes in this PR)**

## Why this exists

`gateway/internal/app` is the wiring layer of `schild run`, but it has grown into the largest and hardest-to-navigate package in the repository:

- **144 files** in a single Go package (50 non-test `.go` files, 94 test files).
- `app.go` is **1,381 lines**: `type App struct` carries 70+ flat fields spanning config overlays, SQLite/audit, WAF/rules, request engines, HTTP listeners, and cluster sync; `New()` is **334 lines**; `Loops()`, `Run()`, and `Apply()` handle per-feature startup, reload, and shutdown inline.
- Roughly **half of the package (~70 files)** is `cluster_*.go` / `cluster_*_test.go`, sitting directly inside `package app` because cluster sync reaches into `App`'s private fields.

New contributors trying to understand how `schild` is wired hit a wall here first.

## Architectural direction: the middle ground

We want the **structural clarity** of Caddy's internal architecture without importing plugin-ecosystem complexity that does not fit a single security gateway.

### What we adopt

| Principle | How it applies to `gateway/internal/app` |
| --- | --- |
| **Uniform lifecycle interfaces** | Components implement small, explicit interfaces (`Provision`, `Validate`, `Start`/`Stop`, `Cleanup`, and optional `Reload`). `App.New`, `Loops`, `Run`, and `Apply` become short, predictable orchestration loops over registered components. |
| **Build new → validate → swap → clean up old** | Settings and config changes build a new immutable instance, validate it, swap it atomically, and clean up the old one. The WAF engine and `gate.Settings` already work this way; this becomes the standard rule for every reloadable component. |
| **Long-lived state outside reloadable modules** | Counters, behaviour learning state, and active blocks live in long-lived state objects that survive config reloads (as `gate`'s `Bind` already does). |
| **Narrow interfaces instead of shared `App` fields** | Subsystems (especially cluster sync) depend on small, explicit Go interfaces rather than reaching directly into `App` internals. |

### What we explicitly do *not* adopt (and why)

1. **No `init()` module registry.**
   Caddy uses `init()` registration because third-party plugins are compiled in dynamically. `schild` is a single gateway: explicit wiring in Go code keeps dependencies statically traceable and easy to read.
2. **No per-feature Caddyfile directives (`schild_waf`, `schild_crawlers`, …).**
   Security stage ordering is a safety invariant, not an operator preference. Operators should never be able to misorder allowlists, body limits, and WAF evaluation in a Caddyfile. The single `schild` directive stays.
3. **No big-bang rewrite of `internal/gate` into naive `Serve(w, r, next)` middlewares.**
   Outer wrappers (`monitoring`, `reqring`, `accesslock`, `connlimit`) fit a `next`-style middleware wrapper cleanly. Inside `gate`'s inspection core (`waf`, `behaviour`, `crawlers`, `humancheck`, `decide`), stages must not write directly to `http.ResponseWriter`: their signals are correlated centrally by `decide` (for `observe` mode, priority rules, `EvalLimits`, and emitting one coherent event/incident). `gate`'s security guarantees remain untouched by this refactor.

## Proposed interfaces (sketch)

Kept intentionally minimal — no framework, no reflection, no `init()` magic:

```go
// Component is a subsystem managed by App with an explicit lifecycle.
type Component interface {
	Name() string // e.g. "diskbudget", "memwatch", "agentapi"
}

// Runner is implemented by components with background work or listeners.
type Runner interface {
	Component
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

// Reloadable is implemented by components that react to runtime config/settings changes.
// Implementations follow build-new -> validate -> swap -> cleanup.
type Reloadable interface {
	Component
	Apply(ctx context.Context, cfg *config.Site) error
}
```

Wiring stays explicit in `app.New`: components are constructed in a clear, readable order and appended to a slice that `Run` starts, `Apply` reloads, and shutdown stops in reverse order.

## Incremental execution plan

Each phase is one (or a few) small, reviewable PRs with **zero behavior change** and `make test` green at every step:

1. **Phase 1 — Introduce lifecycle interfaces & migrate 2–3 leaf loops**
   - Add `Component` / `Runner` / `Reloadable` in `gateway/internal/app`.
   - Migrate small, self-contained background components first (e.g., `diskbudget`, `memwatch`, `bodytemp`, `agentswitch`) out of ad-hoc goroutines in `Loops()` / `Run()` to validate the ergonomics.
2. **Phase 2 — Group `App` struct fields into cohesive sub-structs**
   - Replace the 70+ flat fields on `App` with explicit groups (e.g., `rules`, `listeners`, `telemetry`, `storage`) without changing external behavior or package boundaries.
3. **Phase 3 — Extract `cluster_*.go` out of `package app`**
   - Define a narrow host interface for what cluster sync actually needs from the gateway (blocks, exceptions, routes, rule state, audit, status).
   - Move the ~70 `cluster_*.go` / `cluster_*_test.go` files into a dedicated package (`gateway/internal/clustersync` or `gateway/internal/cluster`). This single step cuts `gateway/internal/app` roughly in half.
4. **Phase 4 — Unify `Apply(SettingsPatch)` reloads**
   - Move remaining per-feature reload branches in `app.Apply` behind the `Reloadable` build-validate-swap contract.

## Guardrails & non-goals

- **No behavior changes:** Every phase is a pure structural refactor; existing unit and integration tests must pass unchanged.
- **No contract, OpenAPI, CLI, or `schild.yaml` changes.**
- **No changes to `internal/gate` security invariants** (`EvalLimits`, fail-closed on timeout/limits, non-blocking storage).
- **Small PRs:** Each PR should be understandable by a human reviewer in ~15 minutes.

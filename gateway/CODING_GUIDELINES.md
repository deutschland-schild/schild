# Gateway Coding Guidelines

Practical rules for keeping `gateway/` readable, predictable, and maintainable for both human developers and AI agents. The structural rules below, except the one on names, are enforced automatically by [arch_test.go](arch_test.go) during `go test ./...` / `make gateway-test`.

## 1. Package boundaries

- **Hot path vs. management:** Keep request-path logic (`internal/core/gate`, `internal/core/caddymodule`, `internal/core/verdict`, `internal/feature/*`) strictly separate from management APIs (`internal/feature/dashboard`, `internal/feature/agentapi`, `internal/feature/integrationapi`).
- **No cross-feature imports:** `internal/feature/<A>` must never import `internal/feature/<B>` or `internal/app`. Share hot-path contracts through `internal/core/verdict` or `contract/*`.
- **Package names with several words use underscores** (`portal_api_keys`, `waf_crowdsec`), and the folder has the same name. This differs from the Go convention on purpose: long names stay readable. Existing names stay as they are.
- **No `internal/*` imports in `internal/core/verdict`:** `internal/core/verdict` stays dependency-free so both `gate` and `feature/*` can import it without cycles.
- **No SQLite or management imports on the hot path:** Hot-path stages read compiled in-memory state (`atomic.Pointer`) only — never synchronous SQLite queries or management packages.

## 2. Explicit wiring & lifecycle (Caddy-inspired, without `init()` magic)

- **No `init()` in `internal/app` or `internal/feature/*`:** Wire components explicitly in `app.New` so every dependency is traceable with "Go to Definition".
- **Use `app` lifecycle interfaces:** New background loops implement `LoopRunner` (or `Starter`), runtime-reloaded components implement `Reloadable`, and resources with shutdown work implement `Cleaner`. Avoid adding ad-hoc goroutines or `Close()` calls directly to `app.go`.
- **Build new → validate → swap → cleanup:** Runtime config changes build an immutable new instance, validate it, swap it atomically, and clean up the old one. Long-lived counters and learning state live outside the reloadable snapshot.
- **Return routes, don't import management servers:** When exposing management endpoints from a feature, return `[]Route` (inspired by Caddy's `AdminRouter`) instead of importing `dashboard` or `agentapi`.

## 3. Hot-path discipline

- **No `time.Sleep` on the hot path:** Use `context.Context` timeouts, bounded semaphores (`EvalLimits`), or tickers in background loops.
- **No `fmt.Print*` in production packages:** Use structured `log/slog` loggers passed explicitly at construction time.
- **Keep hot-path allocations minimal:** Reuse per-request structs (`verdict.Request`) and precompiled lookup tables (`atomic.Pointer`).

## 4. Keep files & PRs small and human-reviewable

- **One responsibility per file:** Do not append unrelated helpers to `app.go`.
- **Comments explain *why*, not *what*:** Skip boilerplate docstrings that merely restate the function name.
- **Contracts first:** Any change to config, OpenAPI, or wire payloads starts in `contracts/` and passes `make contracts-test`.
- **Tests live next to the code:** Every new `verdict.Stage` or `Component` ships with focused unit tests in the same package.

---
id: RFC-0153
title: Unified schild-core Caddy Module for xcaddy and Standalone
status: draft
tier: 3
area: gateway
issue: "#153"
pr: ""
updated: 2026-12-21
summary: Unifies standalone and xcaddy deployments around a single schild-core Caddy module (caddy.app.schild + http.handlers.schild) that orchestrates the Caddy-free gateway/internal architecture through one caddy.UsagePool lifecycle.
---

# RFC-0153: Unified schild-core Caddy Module for xcaddy and Standalone

## 1. Problem & Goal

Today `schild` maintains two parallel integration paths with Caddy v2:

1. **Standalone mode (`cmd/schild` + `internal/app`):** binds a single process-wide gate via `caddymod.Bind(a.Gate)`, drives Caddy internally via `caddymod.Load` / `caddymod.Start`, and maintains custom live-reload plumbing (`ingressreload.go`, `sent.caddyfile`, custom control-socket reload triggers).
2. **`xcaddy` plugin mode (`gateway/caddyplugin` + `app.NewSession`):** hosts Schild inside an external Caddy v2 binary via `caddy.app.schild` and a `caddy.UsagePool` keyed by `(configPath, configDigest, dataDir)`.

Issue #153 explored turning all ~24 internal Schild features into individual Caddy modules. That approach fights Caddy's stateless-per-reload module lifecycle (requiring `UsagePool` workarounds in every stateful module), replaces the newly refactored explicit Go wiring and compile-time import boundaries (`gateway/ARCHITECTURE.md`, `arch_test.go`) with runtime `init()` registration, and pollutes the global Caddy module namespace for `xcaddy` users.

This RFC proposes the inverse: **keep the entire refactored `gateway/internal/` core 100% Caddy-free, and unify both `xcaddy` and standalone around a single public `schild-core` Caddy module** (`gateway/caddyplugin`) that orchestrates `app.Session`, owns the `schild` directive, and lets the standalone `schild` binary be built on top of `caddycmd.Main()` (the FrankenPHP pattern).

## 2. Scope & Non-Goals

- **In scope:**
  - Promoting `gateway/caddyplugin` (`schild-core`) to the **single** Caddy integration layer for both `xcaddy` builds and the standalone `schild` binary.
  - Exposing one cohesive Caddy surface: `caddy.app.schild` (single `caddy.UsagePool`), `http.handlers.schild` (`schild` directive ordered before `redir`), and only genuine Caddy-level hooks (`caddy.listeners.schild_conns`, `caddy.storage.schild_cluster`).
  - Moving Schild's ingress safety invariants (pre-`redir` ordering, no unprotected backend routes, no dropping of locked/maintenance websites on reload) into `schild-core`'s Caddy `Validate()` / provisioning checks.
  - Supporting a global Caddyfile option `schild { config <path> }` alongside per-site `schild` / `schild { config <path> }`.
  - Adding a minimal `--adapter schild` Caddy config adapter so proxy-mode operators (`listen.proxy` + `upstream.url` in `schild.yaml`, no Caddyfile) continue to work seamlessly.
  - Switching `gateway/cmd/schild` to `caddycmd.Main()` with registered Schild host subcommands (`init`, `preflight`, `status`, `allow`, `lock`, `token`, `portal`, `audit`, `rules`, `check`, `firewall`, `logcheck`), plus `caddy-dns/hetzner/v2` compiled only into `cmd/schild` (never into `gateway/caddyplugin`).
  - Removing the dual integration path (`caddymod.Bind`, `ingressreload.go`, `sent.caddyfile`) once both modes run on `app.Session`.
  - Optional config toggle to disable Schild's management listeners (`dashboard`, `agent_api`, `integration_api`) for headless `xcaddy` deployments that only want the WAF/protection pipeline.
- **Explicitly out of scope:**
  - Splitting `internal/feature/*`, `internal/management/*`, or `internal/hotpath/waf` into separate Caddy modules.
  - Replacing `schild.yaml` with a Caddyfile-only configuration grammar (`contracts/config/schild.schema.json` remains the single contract source of truth).
  - Changing the hot-path request pipeline (`internal/gate`, `internal/verdict`, `hotpath/*`), WAF evaluation semantics, or management API contracts.
  - Turning Caddy's TCP admin API (`localhost:2019`) on by default in standalone mode (standalone binds admin to a mode-`0600` Unix domain socket in `<dataDir>`).

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/ingress-and-proxy.md` (`FEAT-01`), `specs/features/gateway-dashboard.md`, `specs/features/access-lock-and-maintenance.md`.
- **Contracts / Schemas / OpenAPI:**
  - `contracts/ingress-order.md` (unchanged invariant: `http.handlers.schild` strictly before `redir`).
  - `contracts/config/schild.schema.json` (optional `management.enabled` boolean, default `true`, validated in Go and Python contract tests).
- **Architecture & Package Boundaries:**

```text
┌──────────────────────────────────────────────────────────────────────┐
│ Entrypoints                                                          │
│  • cmd/schild (standalone): caddycmd.Main() + standard Caddy modules │
│    + gateway/caddyplugin + caddy-dns/hetzner/v2 + Schild subcommands │
│  • xcaddy build --with github.com/deutschland-schild/schild/         │
│    gateway/caddyplugin  (no Hetzner DNS -> zero DNS ID collisions)   │
├──────────────────────────────────────────────────────────────────────┤
│ Caddy Adapter Layer: gateway/caddyplugin (schild-core)               │
│  • caddy.app.schild              (owns ONE caddy.UsagePool)          │
│  • http.handlers.schild          (`schild` directive, before redir)  │
│  • caddy.listeners.schild_conns  (pre-TLS connection limiter)        │
│  • caddy.storage.schild_cluster  (cluster cert storage, optional)    │
│  • caddy.config.adapter.schild   (`--adapter schild` for proxy mode) │
├──────────────────────────────────────────────────────────────────────┤
│ Caddy-Free Core: gateway/internal/*  (enforced by arch_test.go)      │
│  • app (app.NewSession, explicit wiring root, lifecycle loops)       │
│  • gate + verdict + hotpath/* (WAF, decide, clientip, geo, pages)    │
│  • feature/* (accesslock, allowlist, behaviour, blocks, crawlers, …) │
│  • management/* (dashboard, agentapi, integrationapi)                │
│  • host/* + platform/* + store + cluster + auditlog                  │
└──────────────────────────────────────────────────────────────────────┘
```

- **CLI / Config / Reload Behavior:**
  - **Caddyfile (Ingress mode):**
    ```caddyfile
    {
        admin unix//var/lib/schild/caddy-admin.sock
        schild {
            config /etc/schild/schild.yaml
        }
    }

    example.com {
        schild
        reverse_proxy 127.0.0.1:3000
    }
    ```
  - **Proxy mode (no Caddyfile):** `schild run --config /etc/schild/schild.yaml --adapter schild` adapts `listen.proxy` + `upstream.url` into a single-route Caddy JSON config (`http.handlers.schild` -> `reverse_proxy`).
  - **Reload lifecycle (single path for both standalone and `xcaddy`):**
    1. `caddy reload` / `schild reload` validates the new config via `schild-core`'s `Validate()` (rejecting unprotected backends, pre-`schild` rewrites, or dropped locked/maintenance websites).
    2. Unchanged `schild.yaml` (same path + SHA-256 digest + `dataDir`) reuses the live `*app.Session` from `caddy.UsagePool` — zero counter reset, zero second SQLite handle.
    3. Changed `schild.yaml` builds and validates the new `*app.Session` before swapping; if startup fails, the previous live session remains intact (no zombie handler).
    4. Removing all `schild` directives or stopping Caddy releases the last pool reference and calls `Session.Cleanup()` (cancels loops, shuts down management listeners, flushes events/audit, closes SQLite).
  - **Architecture enforcement (`gateway/arch_test.go`):** Add an explicit boundary rule forbidding `github.com/caddyserver/caddy/v2` imports anywhere under `gateway/internal/` (Caddy imports are isolated strictly to `gateway/caddyplugin/` and `gateway/cmd/schild/`).

## 4. Acceptance Criteria

Each criterion maps 1:1 to at least one automated test in the implementation PR.

- **AC-1:** *Single Caddy-free core boundary.* Given `go test -run TestArchitectureImportBoundaries .` in `gateway/`, when all non-test files under `gateway/internal/` are scanned, then zero packages import `github.com/caddyserver/caddy/v2`, and all `0/0/0` quality ratchets pass.
- **AC-2:** *Unified lifecycle & zero-downtime reload.* Given a running Caddy instance (standalone `schild run` or `xcaddy` build) with `schild-core`, when `reload` runs with a modified Caddyfile and unchanged `schild.yaml`, then active rate-limit counters, WAF state, and SQLite handles are preserved (same `app.Session` pointer) with zero dropped in-flight requests and zero leaked goroutines.
- **AC-3:** *Safe `schild.yaml` replacement & rollback on failure.* Given a running `app.Session`, when a reload points to an invalid or unbindable `schild.yaml`, then `Validate()` / `Provision()` fails closed, Caddy keeps the previous config, and the previous `app.Session` continues serving requests without interruption.
- **AC-4:** *Fail-closed ingress validation.* Given a Caddyfile with a `reverse_proxy`, `php_fastcgi`, or `handle_errors` route missing an unconditional `schild` directive (and not in `ingress.unprotected_sites`), or a reload that removes a website with an active `accesslock` / maintenance state, when `validate` or `reload` runs, then `schild-core` refuses the config with a clear error.
- **AC-5:** *Proxy mode without Caddyfile.* Given a valid `schild.yaml` with `listen.proxy` and `upstream.url` and no Caddyfile, when loaded via `--adapter schild`, then requests traverse the exact same `internal/gate` pipeline and reach the upstream, and `schild.yaml` contract vectors pass (`make contracts-test`).
- **AC-6:** *`xcaddy` plugin isolation.* Given `xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin` combined with an external `caddy-dns` provider, then the build succeeds without module-ID collisions (`dns.providers.hetzner` is absent from `gateway/caddyplugin`) and serves sites using `schild`.
- **AC-7:** *Headless management toggle.* Given `management.enabled: false` in `schild.yaml`, when `schild-core` starts `app.Session`, then dashboard, agent API, and integration API listeners are not opened while `http.handlers.schild` continues enforcing all protection stages.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:**
  - Management listeners (`dashboard`, `agent_api`, `integration_api`, `metrics`) remain strictly separate from operator HTTP traffic listeners (`ADR-0007`).
  - Caddy's admin endpoint is **never** exposed on TCP by default in standalone `schild`; it binds to a local Unix domain socket (`0600`) inside `<dataDir>`, matching the current control-socket trust boundary.
  - No new personal data is collected or persisted; `schild.yaml` schema and data-minimization guarantees (`ADR-0008`) remain unchanged.
- **Hot-path impact:**
  - Zero change to `internal/gate`: one `verdict.Request` per request, atomic pointer swaps for rules/policies, zero synchronous SQLite writes, bounded WAF concurrency and timeouts (`ADR-0002`, `ADR-0003`).
- **Failure mode & rollback:**
  - Failed config reloads fail closed and keep the last valid running config and `app.Session` alive.
  - Migration can be executed incrementally: Step 1 completes `schild-core` (`gateway/caddyplugin`) without removing `caddymod.Bind`; Step 2 switches `cmd/schild` to `caddycmd.Main()` and removes `caddymod.Bind` once E2E and soak tests pass.
- **Threat model (Tier 3):**
  - *Threat 1 — Unauthorized Caddy Admin API access:* An attacker on the host or network could POST a Caddy config removing the `schild` directive. **Mitigation:** Bind admin API to a mode-`0600` Unix socket owned by the `schild` service user (never TCP by default), and enforce fail-closed backend protection in `schild-core`'s `Validate()`.
  - *Threat 2 — Reload bypass of active Access Lock / Maintenance:* An operator or automation pushes a Caddyfile reload dropping a locked site block. **Mitigation:** `schild-core` compares active locked websites from the running `app.Session` during `Validate()` and rejects reloads that drop or unprotect them.
  - *Threat 3 — State corruption / double SQLite handles during reload:* Concurrent old and new Caddy configs opening the same `schild.db`. **Mitigation:** Single `caddy.UsagePool` in `caddy.app.schild` guarantees at most one active `app.Session` per `dataDir`; config changes stop/swap cleanly with rollback on bind failure.
  - *Threat 4 — Plugin module-ID collision in `xcaddy` builds:* Importing `schild-core` collides with third-party DNS or HTTP modules. **Mitigation:** `gateway/caddyplugin` registers only `schild`-namespaced modules and explicitly excludes `caddy-dns/hetzner/v2` (verified by `dns_isolation_test.go`).

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`make contracts-test` for optional `management.enabled` and `ingress-order`)
  - [ ] Go architecture, unit, lifecycle & race tests (`make gateway-test`, `make gateway-race`, `go test -race ./caddyplugin/...`)
  - [ ] `xcaddy` integration build test (building `gateway/caddyplugin` alongside a third-party `caddy-dns` module in CI)
  - [ ] Standalone CLI & reload regression tests (`schild run`, `reload`, `validate`, `--adapter schild`, host subcommands)
  - [ ] System / soak test (`tests/testlab/` verifying zero-downtime reload under load)
- **Living Feature Spec(s) to update:** `specs/features/ingress-and-proxy.md` (`FEAT-01`)
- **German user docs to update:** `docs/gateway/` (installation, Caddyfile setup, reload commands, `xcaddy` guide)
- **ADRs created or superseded:** Supersede `specs/adr/0014-embedded-caddy-ingress-runtime.md` with a new ADR documenting the unified `schild-core` Caddy module & `caddycmd.Main()` runtime.

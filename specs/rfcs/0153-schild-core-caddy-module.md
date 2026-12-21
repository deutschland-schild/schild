---
id: RFC-0153
title: Unified schild-core Caddy Module for xcaddy and Standalone
status: draft
tier: 3
area: gateway
issue: "#153"
pr: "#166"
updated: 2026-12-21
summary: Makes Caddy v2 the leading runtime and CLI host for both xcaddy and standalone deployments. One required schild-core Caddy module runs the protection pipeline; the management interfaces, the cluster and the WAF rule repositories are separate, optional Caddy modules. All of them are thin adapters over the Caddy-free gateway/internal core and share a single caddy.UsagePool.
---

# RFC-0153: Unified schild-core Caddy Module for xcaddy and Standalone

## 1. Problem & Goal

Today `schild` maintains two parallel integration paths with Caddy v2:

1. **Standalone mode (`cmd/schild` + `internal/app`):** `schild` owns the process, binds a single process-wide gate via `caddymod.Bind(a.Gate)`, drives Caddy internally via `caddymod.Load` / `caddymod.Start`, and maintains custom live-reload plumbing (`ingressreload.go`, `sent.caddyfile`, custom control-socket reload triggers).
2. **`xcaddy` plugin mode (`gateway/caddyplugin` + `app.NewSession`):** an external Caddy v2 binary owns the process and hosts Schild via `caddy.app.schild` and a `caddy.UsagePool` keyed by `(configPath, configDigest, dataDir)`.

[Issue #153](https://github.com/deutschland-schild/schild/issues/153) asks for two things. First, build the standalone binary in the FrankenPHP style (`caddycmd.Main()`). Second, make Schild a set of Caddy modules of which only `core` is required: take any other module away and the rest still builds and runs. The issue draws 24 modules for that. This RFC adopts the first request in full and the second one as far as a build without the part has a use. The table "Issue #153, point by point" below lists every point.

- **Adopted from [#153](https://github.com/deutschland-schild/schild/issues/153):**
  - `cmd/schild` becomes `caddycmd.Main()` with Schild host commands registered via `caddycmd.RegisterCommand`.
  - Caddy owns config loading, live reloads (`reload`), validation (`caddy.Validator`), and autosave (`--resume`), removing custom reload plumbing (`ingressreload.go`, `sent.caddyfile`).
  - Long-lived state across Caddy reloads lives in a `caddy.UsagePool` rather than process-wide globals (`caddymod.Bind`).
  - Side listeners (dashboard, agent API, integration API, metrics) remain separate from operator HTTP servers.
  - **A part that the gateway can protect without is its own Caddy module.** The management interfaces (dashboard, agent API, integration API), the cluster and the three WAF rule repositories become optional modules. A build without them runs only the protection pipeline inside Caddy (section 3, "Module set").
  - **Small interfaces between the parts.** A feature offers its stage, its routes for each management interface, its shared state and its commands through small interfaces, and imports no other feature. Most of these exist already (`verdict.Stage`, `verdict.Observer`, the lifecycle interfaces and `Route` of `internal/app/lifecycle.go`, `ruleset.Repository`).
  - **Files named after what they plug into** (`api_dashboard.go`, `cluster.go` inside a feature package), for files that this RFC adds or moves.
  - **Each part registers its own subcommands.** `cmd/schild/main.go` is `caddycmd.Main()` and an import list.
  - **`schild.yaml` adapter as the mechanism, Caddyfile as a second front door** (configuration option "A plus B" of the issue).
  - **Module IDs and their JSON are not a public promise,** except `schild` and `http.handlers.schild`, which an operator writes in a Caddyfile.
- **Intentionally changed from [#153](https://github.com/deutschland-schild/schild/issues/153):**
  - **The request stages are not Caddy modules:** access lock, allowlist, behaviour, block rules, crawlers, human check and the WAF engine stay Caddy-free Go packages inside `schild-core`. They implement the same stage interface that #153 draws, so a later split stays a small step. The reasons are in the table below.
  - **The package layout stays:** the five layers of `gateway/ARCHITECTURE.md` are new and `arch_test.go` enforces them. The flat layout of #153 would rename every package again for no change in behaviour.
  - **Modules are adapters, not homes of logic:** Every Caddy module is a thin package under `gateway/caddyplugin/` that attaches a Caddy-free package to the one `app.Session`. The session stays the single owner of long-lived state, so one `UsagePool` is enough.
  - **`xcaddy` is a first-class goal:** #153 keeps the plugin "possible, but not the goal". Here standalone and `xcaddy` share the exact same integration path, and the module IDs are few enough to be a public surface (`gateway/caddyplugin` carries no `caddy-dns/hetzner/v2`).
  - **Admin API over Unix socket:** Rather than exposing Caddy's TCP admin API (`localhost:2019`), standalone binds it to a mode-`0600` Unix domain socket in `<dataDir>`.

This RFC proposes a **Caddy-first** inversion: **Caddy becomes the leading runtime, CLI, and reload engine for both `xcaddy` and standalone deployments**, while the entire refactored `gateway/internal/` core stays 100% Caddy-free. The required **`schild-core` Caddy module** (`gateway/caddyplugin`) bridges Caddy and Schild through one `caddy.UsagePool` and runs the protection pipeline. Optional modules add the management interfaces. The standalone `schild` binary is `caddycmd.Main()` (the FrankenPHP pattern) with all of these modules compiled in.

### Issue #153, point by point

| Point of #153 | In this RFC | Note |
| --- | --- | --- |
| `cmd/schild` is `caddycmd.Main()` | adopted | Phase 2 |
| Every module registers its own subcommands; `cmd/schild` holds only the import list | adopted | The adapter package of a part calls `caddycmd.RegisterCommand` |
| Config loading, reload, validation (`caddy.Validator`) and keeping a sent config (`--resume`) are Caddy's | adopted | Replaces `ingressreload.go`, `sent.caddyfile`, `core.Reload` and `ConfigCheck` of the issue |
| State lives in a `caddy.UsagePool`, no process globals, tests isolated by data directory | adopted, one pool | The session owns all long-lived state; modules hold config and a pointer to it |
| Side listeners stay their own listeners | adopted | `ADR-0007` |
| One handler, fixed order of stages, the operator cannot reorder | adopted | `verdict.Chain` in `internal/gate` |
| Only `core` is required | adopted for 7 parts | Dashboard, agent API, integration API, cluster, three rule repositories. Not for the request stages, see below |
| `api_dashboard`, `api_agent`, `api_integration` as modules | adopted | `schild.management.*`, phase 4 |
| `api_control` as a module | open question 2 | The control socket stays in the core for now |
| `cluster` and `caddy_clusterstorage` as modules | adopted | `schild.cluster`, phase 5 |
| `waf_crs`, `waf_crowdsec`, `waf_local` as child modules of the WAF | adopted | `schild.waf.rules.*`, phase 5 |
| Stages (`accesslock`, `allowlist`, `behaviour`, `blocks`, `crawlers`, `humancheck`, `waf`) as modules | not adopted | A build without the access lock cannot enforce a lock that the store holds, so it would have to refuse to start. The dashboard and the config contract would need a variant for every combination. Nobody has asked for such a build |
| `geo`, `monitoring`, `servercheck` as modules | not adopted | No listener and no heavy dependency of their own, so the rule in section 3 does not apply |
| Interfaces of section 3.2 (`Stage`, `Observer`, `Worker`, `Reconfigurable`, routes per interface, `Replicated`, `Commands`) | adopted | Under the names the code has; `Replicated` is new with phase 5 |
| Modules find each other by type assertion (`Core.Modules`) | adopted for the optional modules | The app loads a whole namespace, as Caddy does for `admin.api.*`. Inside the core the wiring stays explicit Go |
| Files named after the module they plug into | adopted for added and moved files | No mass rename |
| Flat folder layout, folder name equals module name | not adopted | Would undo the layer refactoring |
| Configuration: A (`schild.yaml` adapter) as mechanism, B (Caddyfile global option) as second front door | adopted | The adapter covers every existing `schild.yaml`, with and without `ingress.caddyfile` |
| Module IDs are not a public promise | adopted | Except `schild` and `http.handlers.schild` |
| `xcaddy` plugin "possible, but not the goal" | changed | It is a goal here: both builds use the same path |
| Operations on the running process as a module of Caddy's admin API (`admin.api.frankenphp`) | open question 2 | |

### Comparison of Architectural Options

| Dimension | Current (Dual Path) | Issue #153 (24 Caddy Modules) | This RFC (`schild-core` + optional modules, Caddy-first) |
| --- | --- | --- | --- |
| Leading process & reload engine | `schild` (standalone) / `caddy` (`xcaddy`) | `caddy` (with 24 internal modules) | **`caddy`** (one unified path for both) |
| Internal wiring & boundaries | Explicit Go wiring, `arch_test.go` | Runtime `init()` + type assertions | **Explicit Go wiring, `arch_test.go` preserved** |
| Stateful reload handling | `Bind` global + `UsagePool` (two paths) | `UsagePool` in every stateful module | **Exactly one `UsagePool` in `caddy.app.schild`; optional modules attach to its session** |
| `xcaddy` composability | Good (thin plugin) | Noisy (24 internal module IDs) | **First-class (core plus seven optional modules, no DNS collisions)** |
| Parts that can be left out of a build | None | Every module except `core` | **Management interfaces, cluster, rule repositories; more only by the rule in section 3** |
| Standalone maintenance burden | High (custom reload + `sent.caddyfile`) | High (lifecycle & config complexity) | **Low (standard Caddy CLI, reload, `--resume`)** |

### Pros & Cons of the Caddy-First `schild-core` Approach

**Pros:**
- **One integration path instead of two:** Removes `caddymod.Bind`, custom reload orchestration (`ingressreload.go`, `sent.caddyfile`), and duplicate validation plumbing.
- **Native `xcaddy` citizen:** Operators can compose Schild cleanly with any third-party Caddy modules (e.g. FrankenPHP, `caddy-dns/*`, custom auth/logging plugins) using standard `xcaddy build --with ...`.
- **Standard Caddy operations out of the box:** `run`, `reload`, `validate`, `adapt`, `fmt`, `list-modules`, `--resume`, and standard Caddy systemd/Docker workflows work identically in standalone and `xcaddy`.
- **Clean, Caddy-free Go core:** `gateway/internal/*` keeps explicit dependency injection, fast unit tests, and compile-time import checks without fighting Caddy's per-reload module instantiation.

**Cons & Trade-offs:**
- **Caddy Admin API dependency for reloads:** Standard `caddy reload` requires Caddy's admin endpoint. Standalone mitigates this by binding admin to a mode-`0600` Unix domain socket inside `<dataDir>` instead of TCP `localhost:2019`.
- **CLI surface shift:** Operators interact with Caddy's CLI grammar (`run --config`, `reload`, `validate`) alongside Schild's registered host subcommands (`init`, `allow`, `lock`, `check`, `status`), rather than a custom `schild ingress reload/load` subcommand tree.
- **Proxy mode needs an adapter or minimal Caddyfile:** Plain HTTP proxy setups without a Caddyfile rely on `--adapter schild` (or a generated 5-line Caddyfile) rather than bypassing Caddy's config loader.
- **The wiring root is split once:** Today `internal/app` imports `internal/management/dashboard` in about 14 files. A build without the dashboard needs this wiring moved out of `internal/app` (phase 4). The cluster costs more: 22 `cluster*.go` files in `internal/app` wire it (phase 5). This is the main cost of the optional modules.
- **More build variants to test:** CI has to build and test the core alone and the standard build. Other combinations are built, not tested.
- **Upstream Caddy coupling at the outer shell:** Major Caddy v2/v3 CLI or module-lifecycle changes affect `gateway/caddyplugin` and `cmd/schild` directly (though `gateway/internal/*` remains insulated).

## 2. Scope & Non-Goals

- **In scope:**
  - Making Caddy v2 the leading runtime (`caddycmd.Main()`) and promoting `gateway/caddyplugin` (`schild-core`) and its optional sub-packages to the **single** Caddy integration layer for both `xcaddy` builds and the standalone `schild` binary.
  - Exposing one idiomatic Caddy module surface for the core: `caddy.app.schild` (single `caddy.UsagePool`), `http.handlers.schild` (`schild` directive ordered before `redir`, full Caddy JSON + `UnmarshalCaddyfile` support), and only genuine Caddy-level hooks (`caddy.listeners.schild_conns`, `caddy.storage.schild_cluster`).
  - Exposing read-only Caddy request placeholders (e.g. `{http.vars.schild.outcome}`, `{http.vars.schild.website}`) so operators can log or branch on Schild verdicts natively in Caddy access logs and `handle_errors`.
  - Moving Schild's ingress safety invariants (pre-`redir` ordering, no unprotected backend routes, no dropping of locked/maintenance websites on reload) into `schild-core`'s Caddy `Validate()` / provisioning checks.
  - Supporting a global Caddyfile option `schild { config <path> }` alongside per-site `schild` / `schild { config <path> }`.
  - Adding a `--adapter schild` Caddy config adapter that turns every valid `schild.yaml` into Caddy JSON: proxy mode (`listen.proxy` + `upstream.url`, no Caddyfile) and ingress mode (`ingress.caddyfile` names the Caddyfile, which the adapter adapts and merges). Existing installations keep their files.
  - Switching `gateway/cmd/schild` to `caddycmd.Main()` with registered Schild host subcommands (`init`, `preflight`, `status`, `allow`, `lock`, `token`, `portal`, `audit`, `rules`, `check`, `firewall`, `logcheck`), each registered by the adapter package of the part that owns it, plus `caddy-dns/hetzner/v2` compiled only into `cmd/schild` (never into `gateway/caddyplugin`).
  - Removing the dual integration path (`caddymod.Bind`, `ingressreload.go`, `sent.caddyfile`) once both modes run on `app.Session`.
  - Splitting the management interfaces into three optional Caddy modules (`schild.management.dashboard`, `schild.management.agent_api`, `schild.management.integration_api`), the cluster into `schild.cluster` (with `caddy.storage.schild_cluster`), and the WAF rule repositories into `schild.waf.rules.crs`, `schild.waf.rules.crowdsec` and `schild.waf.rules.local`, so that a build without them runs only the protection pipeline inside Caddy. The existing switches `dashboard.enabled`, `agent_api.enabled` and `integration_api.enabled` in `schild.yaml` stay the way to turn off an interface that is compiled in.
- **Explicitly out of scope:**
  - Splitting the request stages (`internal/feature/*`, `internal/hotpath/waf`, `internal/hotpath/geo`) into separate Caddy modules. The stages keep the interface `verdict.Stage`, so this stays possible later.
  - Renaming or flattening the packages under `gateway/internal/`.
  - Replacing `schild.yaml` with a Caddyfile-only configuration grammar (`contracts/config/schild.schema.json` remains the single contract source of truth).
  - Changing the hot-path request pipeline (`internal/gate`, `internal/verdict`, `hotpath/*`), WAF evaluation semantics, or management API contracts.
  - Exposing Caddy's TCP admin API (`localhost:2019`) by default in standalone mode (standalone binds admin to a mode-`0600` Unix domain socket in `<dataDir>`).

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/ingress-and-proxy.md` (`FEAT-01`), `specs/features/gateway-dashboard.md`, `specs/features/access-lock-and-maintenance.md`.
- **Contracts / Schemas / OpenAPI:**
  - `contracts/ingress-order.md` (unchanged invariant: `http.handlers.schild` strictly before `redir`).
  - `contracts/config/schild.schema.json` (unchanged: `dashboard.enabled`, `agent_api.enabled` and `integration_api.enabled` already exist. A section of `schild.yaml` whose module is not in the build is refused at load with an error that names the missing module, unless its `enabled` is `false`).
- **Architecture & Package Boundaries:**

```text
┌──────────────────────────────────────────────────────────────────────┐
│ Entrypoints (Caddy is the leading process & CLI host)                │
│  • cmd/schild (standalone): caddycmd.Main() + standard Caddy modules │
│    + gateway/caddyplugin/standard (core and all optional modules)    │
│    + caddy-dns/hetzner/v2 + Schild subcommands                       │
│  • xcaddy build --with github.com/deutschland-schild/schild/         │
│    gateway/caddyplugin  (protection only, no Hetzner DNS)            │
│    add --with .../gateway/caddyplugin/standard for the management    │
├──────────────────────────────────────────────────────────────────────┤
│ Required Caddy adapter: gateway/caddyplugin (schild-core)            │
│  • caddy.app.schild              (owns ONE caddy.UsagePool)          │
│  • http.handlers.schild          (`schild` directive, before redir)  │
│  • caddy.listeners.schild_conns  (pre-TLS connection limiter)        │
│  • caddy.config.adapter.schild   (`--adapter schild` for proxy mode) │
├──────────────────────────────────────────────────────────────────────┤
│ Optional Caddy adapters: gateway/caddyplugin/{management,cluster,    │
│ rules}/*                                                             │
│  • schild.management.dashboard        (own listener, login, UI)      │
│  • schild.management.agent_api        (own listener, bearer tokens)  │
│  • schild.management.integration_api  (own listener, portal keys)    │
│  • schild.cluster + caddy.storage.schild_cluster  (mesh listener)    │
│  • schild.waf.rules.crs / .crowdsec / .local  (rule repositories)    │
├──────────────────────────────────────────────────────────────────────┤
│ Caddy-Free Core: gateway/internal/*  (enforced by arch_test.go)      │
│  • app (app.NewSession, explicit wiring root, lifecycle loops)       │
│  • gate + verdict + hotpath/* (WAF, decide, clientip, geo, pages)    │
│  • feature/* (accesslock, allowlist, behaviour, blocks, crawlers, …) │
│  • management/* (dashboard, agentapi, integrationapi; not imported   │
│    by app, so a build without the optional adapters leaves them out) │
│  • host/* + platform/* + store + cluster + auditlog                  │
└──────────────────────────────────────────────────────────────────────┘
```

- **Module set:**

  | Module ID | Go package | In a build | What it does |
  | --- | --- | --- | --- |
  | `schild` (`caddy.App`) | `gateway/caddyplugin` | required | Owns the one `app.Session` in the `UsagePool`: settings, store, websites, events, audit log, the gate with all request stages, the control socket for host commands, the metrics and health listeners |
  | `http.handlers.schild` | `gateway/caddyplugin` | required | The `schild` directive; hands the request to the gate |
  | `caddy.listeners.schild_conns` | `gateway/caddyplugin` | required | Connection limit below TLS |
  | `caddy.config.adapter.schild` | `gateway/caddyplugin` | required | `--adapter schild` for proxy mode |
  | `schild.management.dashboard` | `gateway/caddyplugin/management/dashboard` | optional | Dashboard listener with login and the embedded UI (`internal/management/dashboard`, `internal/webui`) |
  | `schild.management.agent_api` | `gateway/caddyplugin/management/agentapi` | optional | Agent API listener (`internal/management/agentapi`) |
  | `schild.management.integration_api` | `gateway/caddyplugin/management/integrationapi` | optional | Integration API listener (`internal/management/integrationapi`) |

  | `schild.cluster`, `caddy.storage.schild_cluster` | `gateway/caddyplugin/cluster` | optional | This gateway as a node of its group: mesh listener, replication of shared state, certificate storage shared with the group (`internal/cluster`) |
  | `schild.waf.rules.crs` | `gateway/caddyplugin/rules/crs` | optional | Rule repository: OWASP CRS built into the binary |
  | `schild.waf.rules.crowdsec` | `gateway/caddyplugin/rules/crowdsec` | optional | Rule repository: CrowdSec Hub virtual patches |
  | `schild.waf.rules.local` | `gateway/caddyplugin/rules/local` | optional | Rule repository: the operator's `rules.d` |

  - **Rule for what becomes its own module:** a part gets its own Caddy module when it has its own listener or a heavy dependency of its own, and the gateway still protects requests without it. A request stage does not qualify: the stages share one pipeline with a fixed order (`contracts/ingress-order.md`) and one state.
  - **How an optional module joins:** at `Provision` the `schild` app instantiates every registered module of the namespaces `schild.management`, `schild.cluster` and `schild.waf.rules`, as Caddy does for `admin.api.*`. No extra Caddy config is needed. Each module implements one interface of `gateway/caddyplugin` (`Attach(*app.Session) error`) and reads its own section of `schild.yaml`. A management module starts its listener on the session and collects the routes that the features offer for it. The cluster module collects the shared state that the features offer (`Replicated`). A rule repository registers a `ruleset.Repository`. What a module starts lives as long as the session, so a Caddy reload with an unchanged `schild.yaml` does not restart it.
  - **A WAF without a rule repository** starts, evaluates no rules and says so in `schild status` and in the log.
  - **Build variants:** `gateway/caddyplugin/standard` imports the core and all optional modules, like Caddy's `modules/standard`. `cmd/schild` imports it, so the standalone binary is unchanged for operators. An `xcaddy` build chooses: `--with .../gateway/caddyplugin` for the protection pipeline alone, or `--with .../gateway/caddyplugin/standard` for everything, or single packages.
  - **Without the management modules** an operator manages the gateway with `schild.yaml`, the Caddyfile and the host commands over the control socket (`allow`, `lock`, `rules`, `status`).

- **Idiomatic Caddy Integration (CLI, Config, Composability):**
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
  - **Caddy JSON & composability:** `http.handlers.schild` supports both Caddyfile (`UnmarshalCaddyfile`) and native Caddy JSON configuration, composes cleanly with `route`, `handle`, `handle_errors`, and third-party modules (e.g. FrankenPHP `php_server`), and sets read-only `caddyhttp.SetVar` placeholders (`{http.vars.schild.outcome}`, `{http.vars.schild.website}`) for native Caddy access logs.
  - **`schild.yaml` as the entry point:** `schild run --config /etc/schild/schild.yaml --adapter schild` works for every existing installation. In proxy mode the adapter renders `listen.proxy` + `upstream.url` into a single-route Caddy JSON config (`http.handlers.schild` -> `reverse_proxy`). In ingress mode it adapts the Caddyfile that `ingress.caddyfile` names and adds the `schild` app.
  - **Reload lifecycle (single path for both standalone and `xcaddy`):**
    1. `caddy reload` / `schild reload` validates the new config via `schild-core`'s `Validate()` (rejecting unprotected backends, pre-`schild` rewrites, or dropped locked/maintenance websites).
    2. Unchanged `schild.yaml` (same path + SHA-256 digest + `dataDir`) reuses the live `*app.Session` from `caddy.UsagePool` — zero counter reset, zero second SQLite handle.
    3. Changed `schild.yaml` builds and validates the new `*app.Session` before swapping; if startup fails, the previous live session remains intact (no zombie handler).
    4. Removing all `schild` directives or stopping Caddy releases the last pool reference and calls `Session.Cleanup()` (cancels loops, shuts down management listeners, flushes events/audit, closes SQLite).
  - **Architecture enforcement (`gateway/arch_test.go`):** Add an explicit boundary rule forbidding `github.com/caddyserver/caddy/v2` imports anywhere under `gateway/internal/` (Caddy imports are isolated strictly to `gateway/caddyplugin/` and `gateway/cmd/schild/`). Add a second rule: `internal/app` and `gateway/caddyplugin` (the core package) must not import `internal/management/*` or `internal/webui`, and after phase 5 not `internal/cluster`.

- **Phased Migration Plan:**
  1. **Phase 1 — Complete `schild-core` (non-breaking):** Add global `schild { config ... }`, `Validate()` safety checks, `schild_conns` / `schild_cluster` hooks, and request placeholders in `gateway/caddyplugin`.
  2. **Phase 2 — Proxy adapter & `cmd/schild` switch:** Implement `--adapter schild`, switch `cmd/schild` to `caddycmd.Main()` with registered host subcommands, and default standalone admin API to the mode-`0600` Unix socket.
  3. **Phase 3 — Remove legacy dual path:** Delete `caddymod.Bind`, `ingressreload.go`, and `sent.caddyfile`; enforce zero Caddy imports in `gateway/internal/` via `arch_test.go`.
  4. **Phase 4 — Optional management modules:** Move the wiring between the session and the three management interfaces out of `internal/app` into the adapter packages under `gateway/caddyplugin/management/`, add `gateway/caddyplugin/standard`, and enforce the new import rule. Phases 1 to 3 do not depend on this phase.
  5. **Phase 5 — Optional cluster and rule repositories:** Add the adapter packages `gateway/caddyplugin/cluster` and `gateway/caddyplugin/rules/*`, add the `Replicated` interface, and move the cluster wiring out of `internal/app`. This phase starts when phase 4 is merged and the open cluster branches are in, because it touches the same files.

- **Open Questions for Review:**
  1. *CLI compatibility:* Should `schild ingress reload` / `schild ingress validate` remain as thin compatibility aliases delegating to Caddy's `reload` / `validate`, or is a clean cut before 1.0 preferred?
  2. *Control socket and Caddy's admin API:* #153 points at `admin.api.frankenphp`. In standalone mode Caddy's admin socket and Schild's control socket are then two mode-`0600` Unix sockets with the same trust boundary. Should the control API become a module `admin.api.schild` on Caddy's admin socket, so that one socket is left? Under `xcaddy` an operator may run the admin API on TCP `localhost:2019`, where every local process reaches it. The module would have to refuse to load there.
  3. *Caddyfile overrides:* Should `schild.yaml` stay the sole configuration source (with Caddyfile only naming `config <path>`), or should a tiny subset (e.g. `profile`, `data_dir`) also be settable inline in the Caddyfile?
  4. *Stages as modules:* The table in section 1 says why the request stages stay in the core. Is there a build that needs one of them left out?

## 4. Acceptance Criteria

Each criterion maps 1:1 to at least one automated test in the implementation PR.

- **AC-1:** *Single Caddy-free core boundary.* Given `go test -run TestArchitectureImportBoundaries .` in `gateway/`, when all non-test files under `gateway/internal/` are scanned, then zero packages import `github.com/caddyserver/caddy/v2`, and all `0/0/0` quality ratchets pass.
- **AC-2:** *Unified lifecycle & zero-downtime reload.* Given a running Caddy instance (standalone `schild run` or `xcaddy` build) with `schild-core`, when `reload` runs with a modified Caddyfile and unchanged `schild.yaml`, then active rate-limit counters, WAF state, and SQLite handles are preserved (same `app.Session` pointer) with zero dropped in-flight requests and zero leaked goroutines.
- **AC-3:** *Safe `schild.yaml` replacement & rollback on failure.* Given a running `app.Session`, when a reload points to an invalid or unbindable `schild.yaml`, then `Validate()` / `Provision()` fails closed, Caddy keeps the previous config, and the previous `app.Session` continues serving requests without interruption.
- **AC-4:** *Fail-closed ingress validation.* Given a Caddyfile with a `reverse_proxy`, `php_fastcgi`, or `handle_errors` route missing an unconditional `schild` directive (and not in `ingress.unprotected_sites`), or a reload that removes a website with an active `accesslock` / maintenance state, when `validate` or `reload` runs, then `schild-core` refuses the config with a clear error.
- **AC-5:** *Proxy mode without Caddyfile.* Given a valid `schild.yaml` with `listen.proxy` and `upstream.url` and no Caddyfile, when loaded via `--adapter schild`, then requests traverse the exact same `internal/gate` pipeline and reach the upstream, and `schild.yaml` contract vectors pass (`make contracts-test`).
- **AC-6:** *`xcaddy` plugin isolation.* Given `xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin` combined with an external `caddy-dns` provider, then the build succeeds without module-ID collisions (`dns.providers.hetzner` is absent from `gateway/caddyplugin`) and serves sites using `schild`.
- **AC-7:** *Protection-only build.* Given a build of `gateway/caddyplugin` without `gateway/caddyplugin/management/*`, when `go list -deps` runs on it, then no package under `internal/management/` and not `internal/webui` is in the list; and when this build serves a site with `schild`, then every protection stage is enforced, no dashboard, agent API or integration API listener is open, and a `schild.yaml` that enables one of them is refused at load with an error that names the missing module.
- **AC-8:** *Caddy request placeholders.* Given a request inspected by `http.handlers.schild`, when downstream handlers or Caddy access logging read `{http.vars.schild.outcome}` and `{http.vars.schild.website}`, then the evaluated outcome and matched website ID are populated without extra hot-path allocations.
- **AC-9:** *Standard build is unchanged for operators.* Given the standalone `schild` binary (built with `gateway/caddyplugin/standard`) and an existing `schild.yaml`, when it starts, then dashboard, agent API and integration API listen as before, their listeners survive a Caddy reload with an unchanged `schild.yaml`, and `schild list-modules` shows the three `schild.management.*` modules.
- **AC-10:** *Build without a rule repository.* Given a build without `gateway/caddyplugin/rules/crowdsec`, when it starts with a `schild.yaml` that does not enable that repository, then the WAF evaluates the rules of the remaining repositories; and when `schild.yaml` enables it, then the load is refused with an error that names the missing module.
- **AC-11:** *Build without the cluster.* Given a build without `gateway/caddyplugin/cluster`, when `go list -deps` runs on it, then `internal/cluster` is not in the list; a single gateway protects as before, no mesh listener is open, and a `schild.yaml` with a `cluster` section is refused at load with an error that names the missing module.
- **AC-12:** *Existing configuration keeps working.* Given every valid vector of the `schild.yaml` contract, with and without `ingress.caddyfile`, when `--adapter schild` adapts it, then the result loads and the gateway serves the same websites with the same protection as before the change.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:**
  - Management listeners (`dashboard`, `agent_api`, `integration_api`, `metrics`) remain strictly separate from operator HTTP traffic listeners (`ADR-0007`).
  - Caddy's admin endpoint is **never** exposed on TCP by default in standalone `schild`; it binds to a local Unix domain socket (`0600`) inside `<dataDir>`, matching the current control-socket trust boundary.
  - No new personal data is collected or persisted; `schild.yaml` schema and data-minimization guarantees (`ADR-0008`) remain unchanged.
- **Hot-path impact:**
  - Zero change to `internal/gate`: one `verdict.Request` per request, atomic pointer swaps for rules/policies, zero synchronous SQLite writes, bounded WAF concurrency and timeouts (`ADR-0002`, `ADR-0003`).
- **Failure mode & rollback:**
  - Failed config reloads fail closed and keep the last valid running config and `app.Session` alive.
  - Migration executes incrementally (Phase 1 -> Phase 2 -> Phase 3), keeping `caddymod.Bind` intact until Phase 2 passes full E2E and soak verification.
- **Threat model (Tier 3):**
  - *Threat 1 — Unauthorized Caddy Admin API access:* An attacker on the host or network could POST a Caddy config removing the `schild` directive. **Mitigation:** Bind admin API to a mode-`0600` Unix socket owned by the `schild` service user (never TCP by default), and enforce fail-closed backend protection in `schild-core`'s `Validate()`.
  - *Threat 2 — Reload bypass of active Access Lock / Maintenance:* An operator or automation pushes a Caddyfile reload dropping a locked site block. **Mitigation:** `schild-core` compares active locked websites from the running `app.Session` during `Validate()` and rejects reloads that drop or unprotect them.
  - *Threat 3 — State corruption / double SQLite handles during reload:* Concurrent old and new Caddy configs opening the same `schild.db`. **Mitigation:** Single `caddy.UsagePool` in `caddy.app.schild` guarantees at most one active `app.Session` per `dataDir`; config changes stop/swap cleanly with rollback on bind failure.
  - *Threat 4 — Plugin module-ID collision in `xcaddy` builds:* Importing `schild-core` collides with third-party DNS or HTTP modules. **Mitigation:** `gateway/caddyplugin` registers only `schild`-namespaced modules and explicitly excludes `caddy-dns/hetzner/v2` (verified by `dns_isolation_test.go`).

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`make contracts-test` for `ingress-order`; the config contract is unchanged)
  - [ ] Go architecture, unit, lifecycle & race tests (`make gateway-test`, `make gateway-race`, `go test -race ./caddyplugin/...`)
  - [ ] `xcaddy` integration build test (building `gateway/caddyplugin` alone and `gateway/caddyplugin/standard`, each alongside a third-party `caddy-dns` module in CI)
  - [ ] Standalone CLI & reload regression tests (`schild run`, `reload`, `validate`, `--adapter schild`, host subcommands)
  - [ ] System / soak test (`tests/testlab/` verifying zero-downtime reload under load)
- **Living Feature Spec(s) to update:** `specs/features/ingress-and-proxy.md` (`FEAT-01`)
- **German user docs to update:** `docs/gateway/` (installation, Caddyfile setup, reload commands, `xcaddy` guide)
- **ADRs created or superseded:** Supersede `specs/adr/0014-embedded-caddy-ingress-runtime.md` with a new ADR documenting the unified Caddy-first `schild-core` module & `caddycmd.Main()` runtime.

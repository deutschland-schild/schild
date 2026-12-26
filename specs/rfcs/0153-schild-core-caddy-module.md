---
id: RFC-0153
title: Schild as a Set of Caddy Modules for xcaddy and Standalone
status: draft
tier: 3
area: gateway
issue: "#153"
pr: "#166"
updated: 2026-12-23
summary: Makes Caddy v2 the leading runtime, CLI host and configuration source for both xcaddy and standalone deployments. Schild becomes a set of Caddy modules; every request stage, management interface, the cluster and the WAF rule repositories can be left out of a build. Which modules a build must have is the subject of RFC-0174. Each module is a Caddy-free feature package with a small caddymodule subpackage that registers it. Deployment configuration moves into Caddy's config, protection policy lives in Schild's store.
---

# RFC-0153: Schild as a Set of Caddy Modules for xcaddy and Standalone

## 1. Problem & Goal

Today `schild` maintains two parallel integration paths with Caddy v2:

1. **Standalone mode (`cmd/schild` + `internal/app`):** `schild` owns the process, binds a single process-wide gate via `caddymod.Bind(a.Gate)`, drives Caddy internally via `caddymod.Load` / `caddymod.Start`, and maintains custom live-reload plumbing (`ingressreload.go`, `sent.caddyfile`, custom control-socket reload triggers).
2. **`xcaddy` plugin mode (`gateway/caddyplugin` + `app.NewSession`):** an external Caddy v2 binary owns the process and hosts Schild via the app module `schild` and a `caddy.UsagePool` keyed by `(configPath, configDigest, dataDir)`.

The goal: build the standalone binary in the FrankenPHP style (`caddycmd.Main()`), and make Schild a set of Caddy modules of which only the core is required. Take any other module away and the rest still builds and runs. *Changed on 2026-12-23 by RFC-0174: the core is mechanism only, and the pipeline and the storage are modules that others require. A build without one of them is refused at load.*

- **Key Ideas**
  - `cmd/schild` becomes `caddycmd.Main()` with Schild host commands registered via `caddycmd.RegisterCommand`.
  - Caddy owns config loading, live reloads (`reload`), validation (`caddy.Validator`), and autosave (`--resume`), removing custom reload plumbing (`ingressreload.go`, `sent.caddyfile`).
  - Long-lived state across Caddy reloads lives in a `caddy.UsagePool` rather than process-wide globals (`caddymod.Bind`).
  - Side listeners (dashboard, agent API, integration API, metrics) remain separate from operator HTTP servers, to ensure we properly separate the production and management request paths.
  - **We want to make the core as small as possible, and move things out into separate modules with clear boundaries to reduce cognitive load when working on a feature. Goal is that functionality can stay bounded within a single module.**
  
  - **Small interfaces between the parts.** A feature offers its stage, its routes for each management interface, its shared state and its commands through small interfaces, and imports at most the contract of another feature. Most of these exist already (`verdict.Stage`, `verdict.Observer`, the lifecycle interfaces of `internal/core/lifecycle.go`, `ruleset.Repository`).
  - **Files named after what they plug into** (the files `impl/for_dashboard_api.go`, `impl/for_integration_api.go` and `impl/for_agent_api.go` of a feature), for files that this RFC adds or moves.
  - **Each part registers its own subcommands.** `cmd/schild/main.go` is `caddycmd.Main()` and an import list.
- **Details:**
  - **Memory-limit bootstrap.** `cmd/schild` sets `GOMEMLIMIT` before `caddycmd.Main()`, so Caddy's own limit (90 % of memory) does not override the headroom of `ADR-0003`. The `schild` app applies the limit again in `Provision` for `xcaddy` builds.
  - **Testing**: Each module is tested **alone with the core and its dependencies** (to ensure proper module boundaries), and all modules are tested **together** (to ensure conformance of the full application).
  - **One folder per module.** `internal/feature/<name>/` holds the Caddy-free logic; its subpackage `caddymodule/` registers it with Caddy. `feature/` stays as a namespace: it keeps the import rules a plain path check in `arch_test.go`.
  - **Contracts between modules.** What a module takes from others is a small package of interfaces and types, its contract. A module that contributes (routes, a check, commands) implements the interface, and the owner of the contract collects it from the modules of the build. A module that needs a result of another one asks for its interface and decides whether it degrades or fails without it.
  - **Deployment configuration in Caddy, protection policy in the store.** Listeners, storage, cluster and websites are Caddy config. Rule states, rate limits, detectors and retention are policy and change without a reload. Decided as the direction, after phases 3 and 4: "Three kinds of data" in section 3.
  - **There is one running gateway per data directory.** A reload with the same directory keeps it. Feature state stays in Schild's SQLite store, not in Caddy's storage.
  - **Host commands go over Caddy's admin API** (`admin.api.schild`) on a mode-`0600` Unix socket in `<dataDir>`, never on TCP `localhost:2019`.
  - **`xcaddy` is NOT a first-class goal, but a bonus effect.**
  - **Module IDs and their JSON are not a public promise,** except `schild` and `http.handlers.schild`, which an operator writes in a Caddyfile.

### Today and with this RFC

| Dimension | Today (two paths) | This RFC (Caddy-first, a set of modules) |
| --- | --- | --- |
| Leading process & reload engine | `schild` (standalone) / `caddy` (`xcaddy`) | **`caddy`** (one path for both) |
| Working on a feature | Its code is spread over its package, `internal/app` (the access lock alone: 29 references) and the management packages | **One folder per module**; the feature's stage, routes, commands and shared state live there |
| Wiring & boundaries | Explicit Go wiring in the wiring root `internal/app`, `arch_test.go` | **Each module wires itself in its `caddymodule/`**; contributions are found through Go interfaces (contracts); `arch_test.go` keeps Caddy inside `caddymodule/` |
| State across reloads | `Bind` global + `UsagePool` keyed by config path, digest and data directory (two paths) | **`UsagePool` keyed by the data directory**; a changed config reaches the running state through `Apply` |
| Parts that can be left out of a build | None | **Every module except the core** and the few that others require (RFC-0174) |
| `xcaddy` | Thin plugin | Same modules as standalone, a bonus rather than a goal |
| Standalone maintenance burden | High (custom reload + `sent.caddyfile`) | **Low** (standard Caddy CLI, reload, `--resume`) |

### Pros & Cons

**Pros:**
- **One integration path instead of two:** Removes `caddymod.Bind`, custom reload orchestration (`ingressreload.go`, `sent.caddyfile`), and duplicate validation plumbing.
- **A feature stays bounded in one module:** whoever works on it reads one folder, and a test of the module alone proves that it needs nothing else.
- **Standard Caddy operations out of the box:** `run`, `reload`, `validate`, `adapt`, `fmt`, `list-modules`, `--resume`, and standard Caddy systemd/Docker workflows work identically in standalone and `xcaddy`.
- **Caddy-free logic:** the logic of every module stays a plain Go package with fast unit tests; Caddy is confined to the small `caddymodule/` subpackages.
- **`xcaddy` as a bonus:** operators can combine Schild with third-party Caddy modules (e.g. FrankenPHP, `caddy-dns/*`) using `xcaddy build --with ...`.

**Cons & Trade-offs:**
- **Caddy Admin API dependency for reloads:** Standard `caddy reload` requires Caddy's admin endpoint. Standalone mitigates this by binding admin to a mode-`0600` Unix domain socket inside `<dataDir>` instead of TCP `localhost:2019`.
- **CLI surface shift:** Operators interact with Caddy's CLI grammar (`run --config`, `reload`, `validate`) alongside Schild's registered host subcommands (`init`, `allow`, `lock`, `check`, `status`), rather than a custom `schild ingress reload/load` subcommand tree.
- **Proxy mode needs a generated config:** Plain HTTP proxy setups without a Caddyfile get their Caddy config built by Schild (as FrankenPHP's `php-server` does) rather than bypassing Caddy's config loader.
- **The wiring root is taken apart:** `internal/app` (164 files) wires every feature today: 15 files import the management packages, 22 `cluster*.go` files wire the cluster. All of that wiring moves into the modules. This is the main cost of the RFC.
- **More builds to test:** CI tests every module alone with the core and what it reads, and the full build. Other combinations are built, not tested.
- **More module IDs:** about 20 Schild modules appear in `list-modules`.
- **Upstream Caddy coupling at the outer shell:** Major Caddy v2/v3 CLI or module-lifecycle changes affect the `caddymodule/` packages and `cmd/schild` directly; the logic packages stay insulated.

## 2. Scope & Non-Goals

- **In scope:**
  - Making Caddy v2 the leading runtime (`caddycmd.Main()`) and promoting `gateway/caddyplugin` (`schild-core`) and its optional sub-packages to the **single** Caddy integration layer for both `xcaddy` builds and the standalone `schild` binary.
  - Exposing one idiomatic Caddy module surface for the core: the app module `schild` (single `caddy.UsagePool`), `http.handlers.schild` (`schild` directive ordered before `redir`, full Caddy JSON + `UnmarshalCaddyfile` support), and only genuine Caddy-level hooks (`caddy.listeners.schild_conns`, `caddy.storage.schild_cluster`).
  - Moving Schild's ingress safety invariants (pre-`redir` ordering, no unprotected backend routes, no dropping of locked/maintenance websites on reload) into `schild-core`'s Caddy `Validate()` / provisioning checks.
  - Supporting a global Caddyfile option `schild { config <path> }` alongside per-site `schild` / `schild { config <path> }`.
  - The Caddyfile as the only configuration (decided on 2026-12-25): the global option `schild { … }` holds the settings of Schild and its modules, the block of the directive `schild { … }` those of one website. `schild.yaml` goes, without a migration.
  - Switching `gateway/cmd/schild` to `caddycmd.Main()` with registered Schild host subcommands (`init`, `preflight`, `status`, `allow`, `lock`, `token`, `portal`, `audit`, `rules`, `check`, `firewall`, `logcheck`), each registered by the adapter package of the part that owns it, plus `caddy-dns/hetzner/v2` compiled only into `cmd/schild` (never into `gateway/caddyplugin`).
  - Removing the dual integration path (`caddymod.Bind`, `ingressreload.go`, `sent.caddyfile`).
  - Splitting the management interfaces into three optional Caddy modules (`schild.dashboard`, `schild.agentapi`, `schild.integrationapi`), the cluster into `schild.cluster` (with `caddy.storage.schild_cluster`), and the WAF rule repositories into `schild.waf_crs`, `schild.waf_crowdsec` and `schild.waf_local`, so that a build without them runs only the protection pipeline inside Caddy. The switch `enabled` in the settings of the modules `dashboard`, `agentapi` and `integrationapi` stays the way to turn off an interface that is compiled in.
- **Explicitly out of scope:**
  - Changing the hot-path request pipeline (`internal/gate`, `internal/verdict`, `hotpath/*`), WAF evaluation semantics, or management API contracts. Where the pipeline lives and how features plug into it is RFC-0174.
  - Exposing Caddy's TCP admin API (`localhost:2019`) by default in standalone mode (standalone binds admin to a mode-`0600` Unix domain socket in `<dataDir>`).

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/ingress-and-proxy.md` (`FEAT-01`), `specs/features/gateway-dashboard.md`, `specs/features/access-lock-and-maintenance.md`, and every spec whose capability becomes a module (section "Module set"). Their behaviour stays; where the code lives changes.
- **Contracts / Schemas / OpenAPI:**
  - `contracts/ingress-order.md` (unchanged invariant: `http.handlers.schild` strictly before `redir`).
  - `contracts/config/schild.schema.json` goes with `schild.yaml`. The settings of the gateway lie in `apps.schild` (`core/gateway_settings`), those of a module at `apps.schild.modules.<name>`, and the package `config` of the feature describes and checks them. `contracts/config/settings.schema.json` only says which settings hold for a website and which for the gateway. A module that is listed there and not in the build is refused at load by name.
- **Architecture & Package Boundaries:**

```text
gateway/
  cmd/schild/                    caddycmd.Main(), memory-limit bootstrap, import list
  caddyplugin/standard/          imports the core and every module, like Caddy's modules/standard
  internal/
    core/                        REQUIRED module: the schild app and http.handlers.schild
      caddymodule/
      gate/                      the pipeline and its fixed order
      store/ auditlog/ eventlog/ SQLite, who changed what, request events
      sites/                     websites, host -> website
      limits/                    connlimit/ (connections), waitpage/ (waiting page)
      operator_caddyfile/        reads and checks the Caddyfile, for the gateway and the commands
      start_checks/              `schild preflight`, `schild ingress validate`, what `schild run` checks first
      status_command/            `schild status`, `schild health`
      host_commands/             what `schild lock`, `schild status` and the others do in a running gateway
      jobs/ metrics/ stats/ ratelog/ memlimit/ diskbudget/
    feature/                     every other module: one folder each, removable
      accesslock/      impl/ caddymodule/
      allowlist/       impl/ caddymodule/
      behaviour/       impl/ caddymodule/   with the blocks
      bots/            impl/ caddymodule/
      crawlers/        impl/ caddymodule/
      humancheck/      impl/ caddymodule/
      waf/             impl/ caddymodule/
      waf_crs/         impl/ caddymodule/
      waf_crowdsec/    impl/ caddymodule/
      waf_local/       impl/ caddymodule/
      geo/             impl/ caddymodule/
      monitoring/      impl/ caddymodule/
      export/          impl/ caddymodule/
      setup_wizard/    impl/ caddymodule/   commands only
      servercheck/     impl/ caddymodule/
      dashboard/       impl/ caddymodule/
      agentapi/        impl/ caddymodule/
      integrationapi/  impl/ caddymodule/
      dynamic_routes/  impl/ caddymodule/
      cluster/         impl/ caddymodule/
    lib/                         libraries without state: blockpage, buildinfo, clientip, decide, pagekit, passhash, pathtpl, redact, useragent
    host/                        other processes: firewall runner, logcheck, failopen (`schild front`); schild-agent and the server check CLI lie in feature/servercheck/
```

  - **RFC-0174 changes what lies in `core/`.** It keeps the module system, the Caddy app, the way of a config and the entry for commands there. The pipeline (`gate/`, `limits/`, `memlimit/`), the store, the logs, the jobs, the metrics and the checks before a start become modules, and `stats/` goes to the modules that count.
  - **Inside a module folder** the logic is plain Go without Caddy. Files that plug into another module are named after it. Example `feature/accesslock/`, a module that only contributes:

    ```text
    doc.go                 what the feature is
    impl/
      access_lock_service.go         sets and ends a lock and the maintenance mode, and what it shares with the group
      access_login.go, access_page/     the login and the pages
      access_lock_state.go           how it answers a request in place of the website, and what outlives a reload
      persistent_access_lock_state.go   what lies in schild.db
      host_commands.go               what `schild lock` does in the running gateway
      command_lock.go                the command `schild lock` itself
      for_dashboard_api.go           its endpoints in the dashboard API
      for_integration_api.go         its endpoints in the integration API
    caddymodule/           registers it with Caddy, imports impl
    ```

    Example `feature/integrationapi/`, a module that others contribute to:

    ```text
    endpoint.go, answer.go  the contract: Endpoint, ProvidesIntegrationEndpoints. Interfaces, types, constants, and the helpers to answer as the API does
    impl/                the listener, TLS, portal keys, sessions, limits
    caddymodule/         registers it with Caddy, imports impl
    ```

    Every module has the same three parts, also one that no other module uses. The folder itself is what others may import, its contract; the code lies in `impl/`. Without a contract the folder holds only a package comment, as in `export`. A reader never has to ask which kind of module this is.

    `caddymodule/` holds no logic. It registers the module with Caddy (`init()` is allowed only here) and holds the `StatePool` for the little that outlives a reload. A test of the logic needs no Caddy.
  - **Import rules (`gateway/arch_test.go`), switched on for each module when phase 4 makes it one:** a module may import the contract of another module, never its `impl/`; a contract holds interfaces, types and constants and imports no `impl/`, its own included; `impl/` is imported only from below its own module folder; Caddy is imported only in `*/caddymodule` and `cmd/schild`; `lib/` imports neither a module nor the core; `core/` imports no module.
  - **No module inside another.** A module that needs another carries its name as prefix (`waf_crs` needs `waf`) and fails to load without it. It is a module of its own, `schild.waf_crs`, so a build can leave it out.

- **Module set:**

  | Folder | What it does | Owns | Reads from others (without it) |
  | --- | --- | --- | --- |
  | `core` (required) | The `schild` app and the `schild` directive; runs the stages in their fixed order (RFC-0174: the module `hot_path` runs them) | websites, store, audit log, events, resource limits, waiting page (RFC-0174: none of these, each has a module) | — |
  | `accesslock` | Lock a website behind a password; maintenance mode | locks, passwords | — |
  | `allowlist` | Own addresses of the operator and of a website | allowlist; the allow level of a request | — |
  | `behaviour` | Abuse over many requests: scenarios and rate limits per client, and attacks on one target from many rotating addresses, answered without address bans. Manual and agent blocks; command `schild firewall run` | counters, rate limits, wave state, blocks | allow level (degrades) |
  | `bots` | Bot catalogue: who a client claims to be, and whether that is true | catalogue, verified ranges | — |
  | `crawlers` | Crawler policy per website | crawler policies | `bots` (degrades) |
  | `humancheck` | Browser verification, Under Attack | check policies | behaviour verdict (degrades) |
  | `waf` | Coraza engine, rule states, rule exceptions | rule states, exceptions | allow level (degrades) |
  | `waf_crs`, `waf_crowdsec`, `waf_local` | Rule repositories: OWASP CRS, CrowdSec Hub, the operator's `rules.d` | their rules | need `waf` |
  | `geo` | Country and network of an address; database download | geo database | — |
  | `monitoring` | Traffic statistics, request ring | statistics, ring | `geo`, `bots` (degrade) |
  | `export` | Event stream to an external target | export state | — |
  | `servercheck` | Takes the reports of `schild-agent` | last report per host | — |
  | `dashboard`, `agentapi`, `integrationapi` | Their own listener, login or keys | sessions, tokens, portal keys | the routes other modules offer |
  | `dynamic_routes` | Websites added while the gateway runs, over the dashboard API `/api/v0/routes`, in addition to the Caddyfile | `routes.json` (a table in `schild.db` with RFC-0174), the routes of the group | — |
  | `cluster` | This gateway as a node of its group; certificate storage shared with the group | mesh, replication | the state other modules share |

  - **Rule for what becomes a module:** one capability an operator can name and switch off. It owns its data, its check on the request path, its routes, its commands and what it shares in the cluster. The cut follows `specs/features/`. How to check a cut: the module makes sense on its own, its boundary is rarely crossed, and it is deep (a small interface over much behaviour). A cut that shortens the arguments of the calls between two modules is a good sign, one that adds a boolean to them is a bad one. *RFC-0174 adds modules that are no capability of an operator but a part others require (the pipeline, the storage). They are deep in the same way, and nobody switches them off.*
  - **What is not a module:** the core (every module needs it), libraries without behaviour of their own (`lib/`), and processes that do not run inside Caddy (`host/`). A package used by a single module moves into it (`ruleset` into `waf`, `hub` into `waf_crowdsec`, `webui` into `dashboard`). `decide` is an algorithm without state that the gate and the dashboard use, so it goes to `lib/`.
  - **How modules find each other:** every module is one Caddy module `schild.<name>`. What it contributes it says with interfaces, not with more Caddy modules: a second module for its routes would first have to find the running first one.

    ```go
    // feature/integrationapi: the contract
    type ProvidesIntegrationEndpoints interface{ IntegrationEndpoints() []Endpoint }

    // feature/accesslock/internal: the contribution, made in for_integration_api.go
    var _ integrationapi.ProvidesIntegrationEndpoints = (*AccessLockService)(nil)

    // feature/integrationapi/internal: collects before it opens its port
    for _, m := range modules.All[integrationapi.ProvidesIntegrationEndpoints](core.Services()) { … }
    ```

    - `modules.All[T]` returns every module of the build that is a `T`, `modules.Find[T]` the one that is, and an error when there are several. Both are typed; only whether a module is in the build is known at run time. *RFC-0174 replaces `Find` by two functions: `modules.FindRequired[T]` refuses a build without such a module, `modules.FindOrAbsent[T]` returns a value for "not there" that the owner of the contract brings.*
    - *Start:* the app `schild` is the host module and has Caddy load its guests from the namespace `schild` (`ctx.LoadModule`), all of the build. Every guest is made first (`Build`; an error refuses the config), then each looks up the others it needs (`Connect`), then every guest is started (`Start`). *RFC-0174 adds a step between the last two: a module reads what it has stored in `Load`, and an error there refuses the config too.* So all of them exist when one collects, and the order does not matter: Caddy loads the guests of a map in random order.
    - *Reload:* Caddy makes everything anew with each config, and so do the modules: a new set is made and checked next to the running one, takes its place when the whole config has started, and then the old one stops. Requests on their way may still use the old instance after its `Stop`. Listeners share the address (`SchildCore.Listen`, a library with RFC-0174).
    - *Routes:* the API checks login, rights and limits and sets the origin for the audit log before it calls the handler of a module. The handler checks what depends on the content. The URLs and the OpenAPI files in `contracts/` stay; a test compares the routes with the file, so a missing one is noticed. Pages that sum up many modules, such as the overview, stay in the API.
    - *What is not in the build is not in the binary:* a contract pulls in no implementation. A test checks it with `go list -deps` (AC-7).

    | Contribution | Contract in | Collected by |
    | --- | --- | --- |
    | a check in the pipeline (`CrawlerControl`, `WAF`, …) | `feature/<name>` | `core/gate` |
    | a check that answers the request itself (the pages and the login of `accesslock`) | `core/modules` (`Guard`) | `core/gate` |
    | routes | `dashboard`, `agentapi`, `integrationapi` | the API |
    | commands for a running gateway | `core/host_commands` | the admin socket |
    | websites a reload must not take away | `core/modules` (`LocksWebsites`) | the check of a reload |
    | values the group shares | `cluster` (`HasSharedValues`) | the cluster |
    | additional Caddyfile config | `core/modules` | the core, at a start and a reload |
    | a rule repository | `waf` | `waf` |

    *RFC-0174 changes four rows. The checks of the pipeline, also those that answer a request themselves, are stages that the module `hot_path` defines, and a feature brings its code for one in its folder `for_hot_path`. The check of a reload for locked websites lies with `accesslock`. More than one module may add Caddyfile config, and a module may change its own part of the finished Caddy config.*
  - **A WAF without a rule repository** starts, evaluates no rules and says so in `schild status` and in the log.
  - **Build variants:** `caddyplugin/standard` imports the core and all modules. `cmd/schild` imports it, so the standalone binary is unchanged for operators. An `xcaddy` build picks the core and the modules it wants.
  - **Without the management modules** an operator manages the gateway with the Caddyfile and the host commands (`allow`, `lock`, `rules`, `status`).

- **Interfaces between the modules:**
  - **What a module gets from the core** is a small interface, not the whole app:

    ```go
    type Core interface {
        Store(namespace string) store.KV // only this module's rows in schild.db; in one transaction with Audit
        Audit() AuditLog                 // who changed what
        Events() EventSink               // what happened to requests
        Websites() Websites              // host -> website
    }
    ```

    *RFC-0174 takes these four out of the core. The core knows no database: a module finds the storage, the audit log and the events in `Connect`, as it finds any other module. The websites come from the site blocks of the Caddyfile.*

    Logger and metrics come from Caddy (`ctx.Slogger()`, `ctx.GetMetricsRegistry()`). Feature state stays in Schild's SQLite store, not in Caddy's storage: Caddy's storage has no transaction with the audit log, no change notification and a backend the operator can swap.
  - **Every module of the build runs.** `apps.schild.modules` holds settings only. A module that is not named there runs with its defaults, so nobody switches a protection off by leaving a line out. A module that can be off has a setting of its own for it. *Decided on 2026-12-23. Before, a config could list the modules to run.*
  - **A module that is not in the build.** What it does is not there, and the core does not check for it: it does not look for stored locks, blocks, routes or switches that would need the module. Settings for a module that the build lacks are refused by name. The dashboard shows that the module is missing, and its switch cannot be used.
  - **Read APIs.** A result for one request travels on the request (`Exchange`); a field is `nil` when its producer is not in the build, and the reader degrades (the human check without a behaviour verdict). A lookup service (`geo`, `bots`) has a contract; the reader gets it with `modules.Find` and degrades or fails without it. *RFC-0174: no bag travels on the request. A result is the return value of its stage, and the order of the stages hands it on where a later one needs it. A reader asks a lookup service itself.*
  - **State across reloads: as little as possible.** A module lives as long as its config. What must not be lost with a reload is a small value of its own in a `state_pool.StatePool`, a typed wrapper around `caddy.UsagePool`, one for each running gateway. The core gives it back when the config ends, so a module has no `Cleanup`. Such values are: the locks in force and the wrong passwords of `accesslock`, the counted calls of `integrationapi`. What is only expensive to build (the WAF) can lie in a pool under a hash of its settings, as `coraza-caddy` does it: the same settings find it again, changed ones build a new one.
    - *Why:* state that lives on needs code of its own to take over each changed setting. That is why a reload refuses most keys of `schild.yaml` today (`liveKeys`). A setting whose readers are all made anew needs no such code; `integrationapi` was the first. The settings of most modules follow a reload this way, those of `waf`, `monitoring` and `cluster` do not yet.
    - *Still long-lived:* what `internal/app` holds for the features that are no modules yet. Each module takes its part out.

- **Idiomatic Caddy Integration (CLI, Config, Composability):**
  - **Caddyfile (Ingress mode):**
    ```caddyfile
    {
        admin unix//var/lib/schild/caddy-admin.sock
        schild {
            data_dir /var/lib/schild
            profile  standard
            dashboard {
                listen 127.0.0.1:9443
            }
        }
    }

    example.com {
        schild
        reverse_proxy 127.0.0.1:3000
    }
    ```
    The sub-options of `schild { … }` follow the sections of the configuration schema.
  - **Caddy JSON & composability:** `http.handlers.schild` supports both Caddyfile (`UnmarshalCaddyfile`) and native Caddy JSON configuration, and composes cleanly with `route`, `handle`, `handle_errors` and third-party modules (e.g. FrankenPHP `php_server`).
  - **Proxy mode without a Caddyfile** is the command `schild proxy --listen ADDR --upstream URL`. It makes the Caddyfile for one site itself and has no other way through the code. *Decided on 2026-12-25.*
  - **One configuration.** `schild run` reads the Caddyfile that `--config` names, else `$SCHILD_CONFIG`, else `/etc/schild/Caddyfile`. `schild.yaml` and its schema go, and nothing translates an old file. The adapter `schild` stays as a mechanism: it reads the Caddyfile and lets the modules change and check the config before Caddy gets it. Nobody has to name it. Trusted proxies, the headers with the client address and the storage of the certificates are options of Caddy. The data directory, `schild.db` included, stays as it is. What stands in the Caddyfile is fixed, and the dashboard shows it. What is left out, or has the value `dashboard`, is chosen in the dashboard. *Decided on 2026-12-25.*
  - **A setting that the dashboard can change too** (the states of the rule repositories and the strictness of the CRS, the detection of `behaviour`, the retention): a value in the Caddyfile is fixed. The dashboard and the agent API show that it is set in the Caddyfile and refuse to change it. What the Caddyfile leaves out can be changed there, and the value `dashboard` says so in the file (`state dashboard`). Only these settings take that word. So no edit of the Caddyfile is without effect, and no change is laid over a value of the file. *Decided on 2026-12-25. Before, the change in the dashboard won until somebody reset it.*
  - **The states of the rule repositories for one website** lie in its site block: `schild { rules { crs detect } }`. The dashboard shows them and does not change them. *Decided on 2026-12-25.*
  - **Reload lifecycle (single path for both standalone and `xcaddy`):**
    1. `caddy reload` / `schild reload` validates the new config in the modules' `Validate()` (rejecting unprotected backends, pre-`schild` rewrites, or dropped locked/maintenance websites).
    2. Every module finds its long-lived state in its pool by the data directory: no counter reset, no second SQLite handle, no restart of a listener.
    3. `Provision` and `Validate` only check. The new configuration reaches the running state when Caddy reports the event `started`: every app of the config runs, and the old config has not ended yet. A load that fails before that has changed nothing, so there is nothing to roll back.
    4. Stopping Caddy, or a config without the `schild` app, releases the last pool reference: loops are cancelled, management listeners shut down, events and audit flushed, SQLite closed.
  - **Management listeners** (dashboard, agent API, integration API, metrics, health) are opened by their module with plain `net.Listen` and served by its own `http.Server`. They never use Caddy's listener pool, which shares one socket between everyone who asks for the same address. `Validate()` refuses a management address that an HTTP server of the config also uses.
  - **Host commands** are CLI commands registered with `caddycmd.RegisterCommand`. They reach the running gateway through `admin.api.schild_*` routes on Caddy's admin socket (mode `0600`, in `<dataDir>`), which replaces the control socket. A route answers `503` while the gateway starts or stops. When the admin API listens on TCP (Caddy's default under `xcaddy`), the routes answer `403`.
  - **Memory limit:** `cmd/schild` sets `GOMEMLIMIT` before `caddycmd.Main()`; Caddy's own limit (90 % of memory) then stays off and the headroom of `ADR-0003` holds. The `schild` app applies the limit again in `Provision` for `xcaddy` builds.
  - **Logging** goes through Caddy (`ctx.Slogger()`). The audit log and the event log are Schild's own data and stay in the store.

- **Phased Migration Plan:**
  1. **Phase 1 — Caddy-first runtime:** switch `cmd/schild` to `caddycmd.Main()` with the memory-limit bootstrap and registered host commands, bind the admin API to the mode-`0600` Unix socket, add `admin.api.schild_*` for host commands and `--adapter schild`, and key the state by the data directory.
  2. **Phase 2 — Remove the dual path:** delete `caddymod.Bind`, `ingressreload.go`, `sent.caddyfile`, the control socket transport (`internal/control`) and `app.Session`.
  3. **Phase 3 — Layout:** create `internal/core/`, `internal/lib/`, `internal/host/` and `internal/feature/`, move the packages without changing behaviour. The import rules of section 3 come with phase 4. The package moves are commits of their own, and every commit builds.
     - First a test that fails when `arch_test.go` or the import test of `schild-agent` names a package that does not exist. Without it these checks would pass after a move and check nothing.
     - `portalkeys` moves into `integrationapi/`. The agent API still imports it, as a named exception in `arch_test.go`, until phase 4.
     - `cluster` stays where it is and moves later.
     - A package goes to `lib/` only when it keeps no state. With state it belongs to the core or to a module: `ratelog` and `stats` to the core.
     - `caddymod` moves as a whole to `core/caddymodule`. It holds logic, the checks of a Caddyfile above all, which comes out in phase 4.
  4. **Phase 4 — Modules, one at a time:** move each module's wiring out of `internal/app` into its folder and add its `caddymodule/`: first `accesslock` as a whole, because it uses almost every contract and shows whether the cut holds, then the other protections, then the services (`geo`, `bots`, `monitoring`, `export`, `servercheck`). `caddyplugin/standard` grows with each module. The cluster comes last, because it shares data for almost every module. It does not wait for the old cluster branches: none has an open pull request. The import rules hold for a module from the commit that makes it one; AC-1 is due at the end of this phase. `agentapi` and `dashboard` become modules when their routes lie with the features and what is left is the interface itself: the listener, tokens or login, limits, the call log, the switch.
     - After the cluster, what is left of `internal/app` moves to the top level of `internal/core` as a pure move: `gateway.go`, `reload.go`, `modules.go`, `caddyfile.go`, and the type is `core.Gateway` instead of `app.App`. They are the entry points for a reader. By then `core` imports no module.
     - *All code of the group lies in one module,* `schild.cluster`: `internal/cluster`, `internal/app/cluster*.go`, the certificate storage of the group and what other features hold of its protocol today. A feature only says which of its values are shared. The node goes on through a reload, so its state lies in a `StatePool`. *Changed on 2026-12-23 by RFC-0174: the cluster provides the mesh and the membership and names no feature. A feature registers in its folder `for_cluster` and moves what it receives into its own structure there. `waf`, `servercheck` and `monitoring`, which the cluster finds by name today, follow that way.*
     - What `dynamic_routes` knows of the group (handing a route over, stale routes, notes of cancelled ones) moves to the cluster module. `dynamic_routes` keeps storing, removing and what changed.
     - `behaviour` and `blocks` are one module, `schild.behaviour`: the scenarios, the rate limits and every block of a client or for a website, whoever set it. The gate would have to ask two modules about one client otherwise, and a release has to end the block and forget the counters in one step. The gate meets the module three times in a request and gets one type back when the request must stop, `modules.Refusal`. The other modules follow with this type. The handover to the firewall stays in the app for now.
     - `monitoring` is one module, `schild.monitoring`: the numbers, the server samples and the request ring. The gate reports a finished request in one call. The core keeps only the calculation of the file sizes for the disk budget, in the contract. Which bot a User-Agent names is asked of `schild.bots` alone. The protocol of the group stays with the cluster.
     - Each API owns its keys, in a package below its folder: `integrationapi/portal_api_keys` and `agentapi/agent_api_keys` (or a file of `agentapi`, when it stays small). There is no shared package for keys: a portal key is exchanged for short sessions of one website, an agent key is sent with each call and has a scope.
     - A module brings its routes for another interface: `integrationapi` the routes `/portal-keys` of the agent API, `agentapi` the dashboard's list of keys and calls. The URLs stay.
     - *Order:* first every move (`monitoring`, `agentapi`, `dashboard`, `cluster`, the rest of `internal/app`), then what splits or renames further: the rule repositories as modules, the names of types, the pages of `waf` and `behaviour`.
     - *Proposed for the two interfaces, unless somebody objects:* a build without `agentapi` or `dashboard` refuses to start while that one is switched on, in `schild.yaml` or in the dashboard. `dashboard.enabled` is `true` by default, so a build without it needs `false` there. A module says for each of its routes in the agent API whether it writes; today the agent API has a list of the POST routes that do.
     - The table `agent_tokens` stays as it is, the nodes of a group share it.
     - `dynamic_routes` takes the code out of `internal/app/routes*.go` and `management/dashboard/routes.go`. At every start and reload the core asks the modules for additional Caddyfile config, and it is the one that has some. The core puts that text behind the Caddyfile before Caddy adapts it, so a reload has no moment without these websites. The text can take a name over (`shop.example` next to `*.example`), so every check looks at the complete result: a backend without `schild` and a change of a locked website are refused. The core does not know `routes.json`. A module cannot change the finished JSON: it could take the protection off another website, and the sorting of the sites and the merging of their TLS settings would have to be built again. The API path, the file and the record class `routes` keep their names. The provisioning API may later replace this module or build on it.
       - *Changed on 2026-12-23 by RFC-0174:* websites are still added as Caddyfile text and never by changing the JSON. Three things change. More than one module may add text, site blocks only, and two modules that name the same host are refused. A module may change its own part of the finished Caddy config (the group its storage, the pipeline its wrapper around the connections); every module changes first, then every check looks at the result. And the file `routes.json` goes: the routes are a table in `schild.db`, which the module reads before it is built.
  5. **Phase 5 — Configuration in Caddy:** the global option `schild { … }` becomes `apps.schild`, and its blocks and keys have the names of that JSON. Then the keys of `schild.yaml` move to the module that uses them, one module at a time: `retention` and `storage` to `storage`, `audit` to `audit_log`, `listen.metrics` to `metrics`, the limits of `waf` and `waiting_page` to `hot_path`, the time limits of the rules to `waf`. `profile`, `node_name` and `listen.health` belong to the app `schild`. `schild.yaml`, `config.Site` and the list of keys only a start reads (`liveKeys`) go last; a module names its own (`HasStartOnlySettings`).

- **TODO (not part of phases 1 and 2):**
  - *`sent.caddyfile` at the upgrade (decided):* a copy that holds the Caddyfile of `schild.yaml` and the routes only is removed at the start, nothing is lost with it. With any other copy the gateway refuses to start and says what to do: copy it over the Caddyfile, or delete it.
  - *`schild ingress validate`:* is to be dropped. `schild validate` and `schild preflight` check most of it. What is left (file access, certificate storage, DNS token) comes back in `feature/setup_wizard`, if it is needed.
  - *Names of the modules (TO DISCUSS, nothing is decided):* the names in the code stay as they are until then. To settle before a release shows the module IDs to operators.

    | Today | Possible name | Why |
    | --- | --- | --- |
    | `integrationapi` | `integration_api` | as the URL, and as the section of `schild.yaml` was called |
    | portal keys (`portal_api_keys`, `schild portal`) | named after the integration API too | one word for one thing; the config where it says portal as well |
    | `behaviour` | `abuse_detection` | says what it is for; the section `behaviour` and the API paths have the old name |
    | `bots` | `bot_detection` | finds out which bot a client is, and decides nothing |
    | `crawlers` | `crawler_policy` or `crawler_detection` | decides which bots a website lets in |
    | `accesslock`, `humancheck`, `servercheck`, `agentapi` | with an underscore or not | case by case |

  - *Modules of third parties (decided on 2026-12-26, being built):* somebody outside this repository has to be able to write a Schild module against the contracts and to build it into a Caddy, and an `xcaddy` build has to be able to pick single modules. Neither works while every package lies below `gateway/internal/`. This goes further than "a bonus effect" in section 1, which is to be reworded with this point.
    - **The layout** stays as it is and moves one level up *(built)*: `gateway/core/` holds the contract of the core, `gateway/feature/<name>/` a feature with its contract, `config/` and `caddymodule/`, and `gateway/internal/` the rest of the core, `lib/`, `host/`, the tools and the harness of the tests.
    - **`impl` becomes `internal`,** feature by feature: a feature is renamed when nothing outside it imports its `impl` any more. Go refuses such an import in a test as well, and tests and the harness imported the `impl` of 24 features. *Built for every feature. The code of `preflight` lies in `cmd/schild/internal/preflight`, because only the program `schild` has these checks; `feature/preflight` is the contract.*
    - **What tests of others need of a feature** it offers in `feature/<name>/<name>test/`, as `audit_log/audittest` does. *Built. Only tests, their harness and the programs for the build import these packages, and a test checks that.*
    - **Public of the core:** `modules`, `state_pool` and `command_line`. `gateway_of_config` and `gateway_settings` stay internal. Open: `host_commands` (it only carries messages, their types are private in the features, so it can become public when a module of a third party needs a command), `caddy_config`, of which features use two functions in commands, and `caddymodule`.
    - **Public of a feature** is only what another module uses or offers (decided on 2026-12-26, `gateway/CODING_GUIDELINES.md`). What only the feature itself uses lies in its `internal`, also when it is the contract between its service and its own endpoints. The value for a missing module stays public. The packages below `storage` may be public. *Built: `diskbudget`, `webui`, `host_check`, `host_agent`, `host_setup` and the rows of `outbox` are internal, and the contracts of the features are smaller.* Open: `outbox`, `stored_events`, `ruleset`, `hard_limits` and `reqring`, which the contracts of others show or use, and `portal_api_keys`, `host_cli` and `waf_crowdsec`, which can become internal after more work.
    - **`gateway/internal/core` does not become `gateway/core/internal`** (decided on 2026-12-26): Go lets only code below `gateway/core` import that, and 30 packages outside of it need the rest of the core. Everything in `gateway/core` would make it public.
    - **`lib/` is not opened as a whole.** A package of it becomes public when it belongs to how a module of Schild behaves.
    - **No feature imports the `impl` of another one.** `storage/store` no longer imports the tables of five features: each feature registers its own in the `init` of its `caddymodule` (`table_definitions.Register`), with a version and migrations of its own, so a module of a third party can have tables in `schild.db` too (ADR-0011, note of 2026-12-26). `waf_crowdsec` no longer imports the engine of `waf`.
    - **A group with different modules** *(built on 2026-12-26)*: no module is mandatory for a group. A gateway shares what its own modules share, and keeps and hands on the records of the rest, also of tables no contract names. A module that comes back takes the state of the group first. The dashboard names a missing module when two gateways have the same version (`contracts/cluster.md`, section 5, "Modules"). `cluster.SharesForAbsentModules` is gone.
    - **The public packages are a fixed list that a test checks,** so that nothing becomes public by accident. Each one says in its `doc.go` how stable it is. *Built: `gateway/public_surface_test.go` has the list, with the packages that are open.* For now the whole API of the modules is unstable, and it stays so after Schild 1.0 until it is decided otherwise.
    - **Tests hold it:** `TestFeaturesUseOnlyWhatAThirdPartyCould` (`gateway/public_surface_test.go`) lists what stands in the way today, and the lists only shrink. `TestPublicPackagesShowNoInternalType` (`gateway/public_exposure_test.go`) does the same for internal types in public signatures: two are left. *Built:* `gateway/caddyplugin/from_outside` makes a Go module outside this repository, builds the core with the two mandatory modules and one feature at a time, and starts each build. No feature needs another one to start. It also builds and runs `gateway/examples/slow_requests`, a small module of a third party in a Go module of its own.
    - **What is still in the way of a build from outside:** `gateway/go.mod` pins a version of `contract` that lacks packages the gateway imports. Inside this repository `go.work` hides that. Until the pin follows, a build from outside needs `replace` for `contract`, as the tests have it.
    - **Not checked: a reload in a build with Multipath TCP.** `schild` turns it off (`//go:debug multipathtcp=0` in `cmd/schild`), because the socket of an address cannot be kept with it (`reload_socket`). A build with `xcaddy` has a `main` of its own, and Go listens with Multipath TCP there when the kernel has it, so a reload may break single connections. `GODEBUG=multipathtcp=0` in the environment turns it off. To test on a Linux kernel with Multipath TCP.
    - **The order:** the imports of a foreign `impl` in the code; `core/modules` without `gateway_settings`; the three packages of the core move; the features move, one per commit; the two tests from outside *(built)*; then the open lists.
  - *Older bugs (TO DISCUSS, nothing is decided):* they were there before the features became modules, and the moves left them as they were.
    - **The browser check never reacts to an attack wave or to aggressive crawling.** `contracts/human-check.md` and FEAT-08 name both as triggers, and `contract/humancheck` decides by them. The gate never fills the two values (`HumanCheckRequest.DistributedWave` and `AggressiveCrawlHit`), so neither trigger ever fires. The third one, a rate limit that is exceeded in a shared network, works.
      - Before anyone fills them: a wave triggers the check on a website whose browser check is `off` as well, and `off` is the default. Visitors would see the check on websites where nobody switched it on.
      - To decide: does a wave trigger it everywhere, only where the check is on, or not at all? And does aggressive crawling trigger it, as the mode `findings` says? What is dropped leaves the contract, the vectors and FEAT-08 too.
    - **The counts of a rate limit could move to another limit.** *Fixed on 2026-12-25: they lie under the id, and for a limit without one under what it says.* They lay under the client and the position of the limit in the list (`bucketKey` in `feature/behaviour/internal/behaviour_engine/rate.go`), not under its id. After a limit is added in front of others or removed, a client goes on under another limit with the count of the one that had the position before: it is refused too early or too late, until the count has refilled.
      - Agreed in principle, after the moves: count under the id of the limit. The count lies in memory only, so nothing has to be migrated.
      - The id alone is not enough: a limit in the config without an `id` gets one from its position (`config-1`, `config-2`, in `feature/behaviour/config`). Such a limit needs a key made of what it says (route, methods, limit), or the `id` becomes mandatory.

  - *Bug this RFC brought, to fix before a release:* **`config_sha256` stays the old one after a reload.** `setConfigHash` runs at the start and when `rules.d` changes. Before, a changed `schild.yaml` started a new gateway, which read the file anew. Since a reload takes over settings, the agent API shows the hash of the file before, and so does the comparison of the configs in a group (seen in the code only).
    - It also reads the file from disk: after a change in `rules.d` the hash can be that of a `schild.yaml` that was edited and never loaded.
    - Set it when a config takes effect (`SiteChange.Apply`), from the text that was loaded, and keep that text for `rules.d`. With a test that reloads a changed file.
  - *`monitoring`, to simplify later:* `MonitoringState.Destruct` leaves the files open when a config was started, because Caddy could clean up the module before the gateway. The core now always stops the gateway first, so `Destruct` can close them in every case.
  - *Findings in `export` (all fixed on 2026-12-25, each in a commit of its own):* from the review of the model feature. B1 to B6 were there before the features became modules, N1 and C1 came with the moves.
    - **B1: blocked events go to OTLP as INFO.** `otlpSeverity` looks for outcomes that start with `blocked_`, as requests have them. Events say `blocked`. Treat that as WARN, and test with an event the gate writes: the test today uses an outcome no event has.
    - **B2: NATS counts records as dropped that arrive later.** While the connection is down, nats.go keeps messages in a buffer of 8 MB and sends them after the reconnect. `nats.ReconnectBufSize(-1)` makes the number right, and fewer records arrive after a short outage.
    - **B3: Stop does not interrupt a NATS server that does not answer.** `Connect` and the plain `Send` ignore the context, so Stop takes its full five seconds and the last count is lost. `Connect(ctx) error`, and a flush that ends with the context.
    - **B4: records an OTLP server rejects count as sent.** It can answer 200 with `partialSuccess.rejectedLogRecords`. Read it and count them as dropped. `sent` in the contract of `ExportSink.Send` means "from the front of the batch", which does not fit here.
    - **B5: `ip_mode: none` lets a network through in a text.** The summary of `schild.access.prefix_locked.v1` names the locked network. Take it out, the event has a field for it, and look at the other summaries.
    - **B6: Stop without Start loses records uncounted.** Whether the gateway can get there is not known. Count what is left in the queue as dropped.
    - **N1: `gatewayNodeID` holds the name of the gateway, not an ID.** The ID in a group is `groupNodeID`. Call it `gatewayName`; the field `node` in the exported JSON stays.
    - **C1: three texts are out of date.** `feature/export/doc.go` does not say that failed sends count as dropped too; `specs/features/monitoring-and-request-ring.md` names the old hooks; RFC-0145 names the old packages and types and is still a draft.

  - *Provisioning API:* takes the place of `schild ingress load` for a program that manages websites. `PUT /api/v0/routes/{id}` is a possible start. Nothing is designed yet.
  - *Settings read only at the start:* trusted proxies, body and connection limits, rules, monitoring, cluster and others are fixed when the state is built. AC-2 wants every changed `schild` setting to reach the running state. Until a module can do that, a reload that changes such a key is refused and names the key. Each module of phase 4 shortens the list.
  - *The app must not own the Caddyfile (before phase 3):* the Caddyfile is Caddy's input, the `schild` app needs only what follows from it. Today `apps.schild.caddyfile` carries the text, and the module adapts it a second time.
    - [ ] The adapter writes the websites into `apps.schild`, with a fingerprint of the routes that serve each one. `app.Options.Caddyfile` becomes `app.Options.Websites`. The second adapting goes, and with it the check for an import that changed while it was read. *RFC-0174 goes another way: the app `schild` walks the routes Caddy has provisioned and tells each `schild` handler its website. The name of a website can be set in the block (`schild { name shop }`).*
    - [ ] Show first that the fingerprint can replace the check of locked websites, which compares the routes of both configs today: it must let nothing through that is refused now. The existing tests of that check are the measure.
    - [ ] The audit entry `config.apply` of the Caddyfile takes a digest from the config instead of the adapted JSON.
    - [x] The dynamic routes still need the text: they are put behind the Caddyfile that runs. The module `dynamic_routes` does it.

- **Considered: one Caddy app for each feature** instead of guests of the one app `schild`. `caddy-crowdsec-bouncer` does it so: the app `crowdsec` holds the state, and a module in each foreign namespace (`http.handlers`, `layer4.matchers`, `admin.api`) finds it with `ctx.App`. It has to, because those hosts belong to others. The hosts here are Schild's own, so one module that says with interfaces what it brings takes the place of an app and five or six small modules, and the compiler checks it. The logic knows no Caddy either way, so a later change stays in `caddymodule/` and the collecting.
- **Later (optional, no part of this RFC's phases):** nothing in the move to Caddy needs these.
  - *Request placeholders:* `{http.vars.schild.outcome}` and `{http.vars.schild.website}`, so that Caddy's access log and the handlers behind `schild` see what Schild decided.
  - *One word for both keys:* "portal API key" and "agent API key" in the docs, the help and the dashboard (today "portal key" and "agent token"). The prefixes `spk1_` and `sat1_`, the API paths, `schild portal`, `schild token` and the names in the database and the audit log stay.
  - *A module for developers ("Internals" or "Developer"):* shows inside the running gateway which modules the build has and what each brings: its routes in the dashboard, agent and integration API, its host commands, its guards and what it shares with the group. It collects them with `modules.All`, as the APIs do.

- **Three kinds of data (decided as the direction, not part of phases 1 to 4):** the names are TEMPORARY, above all RuntimeSettings. Do not use them in code, the API or the docs for users before they are settled.

  | Kind | Examples | How it changes | Lives in |
  | --- | --- | --- | --- |
  | *Config* | listeners, storage, cluster, websites | can change, with a clear lifecycle: check, load, in force or refused as a whole; also over a provisioning API | the Caddyfile, Caddy's config |
  | *RuntimeSettings* (TEMPORARY name) | rate limits, rule states, detectors | on demand, in effect almost at once, without a reload; a change is stored and outlives a restart | Schild's store |
  | *Signals* | request events, statistics, counters | written by the gateway, never set by hand; can trigger a change of RuntimeSettings | Schild's store |

  - A setting belongs to one kind and has one place, so no kind overrides another. *Until policy leaves the configuration, section 3 says which place wins: the Caddyfile, and the dashboard shows it.*
  - The whole configuration moves to the Caddyfile, and `schild.yaml` goes (phase 5).
  - To settle before it is built: a better name than RuntimeSettings; the kind of every key of `schild.yaml`; what the provisioning API is and who may call it; how a change that signals triggered differs from one a person made (audit log, taking it back, which one wins).

- **Decided for the migration:**
  - *Old calls:* a clean cut. `schild run -config FILE` and a bare `schild run` are not translated; the call is `schild run --config FILE --adapter schild`. The release notes and the operator docs explain the change; the systemd unit, the image and the test lab change with it.
  - *Names:* a package or folder name made of several words is written with underscores (`portal_api_keys`, `waf_crowdsec`), and the package is named like its folder. Existing names stay unless a phase renames them.
  - *Logging* moves to Caddy in every phase for the code that phase touches, not at the end.

- **Open Questions for Review:**
  1. *Ingress commands:* Answered: `schild ingress reload` and `load` go now, together with the stored copy `sent.caddyfile`. `schild reload` takes the place of `reload`. `validate` stays for now and is to be dropped (TODO in section 3).
  2. *Lifetime of `--adapter schild`:* Answered on 2026-12-25: `schild.yaml` goes in phase 5. The adapter stays and reads the Caddyfile, because the modules change and check the config there; the binary names it itself. There is no `schild migrate`; the docs for operators show the Caddyfile.
  3. *Protection policy:* Answered: yes, it leaves the configuration later ("Three kinds of data" in section 3).
  4. *Unprotected backends under `xcaddy`:* With `--adapter schild` the Caddyfile is checked by the adapter and again by the `schild` module (AC-4). A Caddy built with `xcaddy` that runs its own Caddyfile is not checked: a site that reaches a backend without `schild` runs, as before. Refusing it would stop installations that have such sites on purpose. Options: leave it, write a warning to the log, or refuse unless the site is in `ingress.unprotected_sites`. Caddy clears the JSON of a module once it has loaded it, so the check would have to walk the provisioned handlers. Settled is the access lock: while a lock or a maintenance mode is on, a reload with such a Caddyfile is refused. Still open: a config without any `schild` directive never reaches the module and ends the gateway, locks included. *RFC-0174: `schild off` in a site block takes the place of `ingress.unprotected_sites`, so the Caddyfile itself says which site runs without Schild on purpose.*

## 4. Acceptance Criteria

Each criterion maps 1:1 to at least one automated test in the implementation PR.

- **AC-1:** *Import boundaries.* Given `go test -run TestArchitectureImportBoundaries .` in `gateway/`, then Caddy is imported only in `*/caddymodule` and `cmd/schild`, a module imports at most the contract of another one, `lib/` imports neither a module nor the core, the core imports no module, and all `0/0/0` quality ratchets pass.
- **AC-2:** *Reload keeps state.* Given a running gateway (standalone `schild run` or `xcaddy` build), when `reload` runs with a modified Caddyfile, and again with a modified `schild` configuration, then every module keeps its state (same pool entry, rate-limit counters, WAF, SQLite handle, management listeners), no in-flight request is dropped and no goroutine leaks.
- **AC-3:** *Failed load changes nothing.* Given a running gateway, when a reload carries an invalid or unbindable configuration, then `Validate()` / `Provision()` fails closed, Caddy keeps the previous config, and the running state keeps the values of that config.
- **AC-4:** *Fail-closed ingress validation.* Given a Caddyfile with a `reverse_proxy`, `php_fastcgi`, or `handle_errors` route missing an unconditional `schild` directive (and not in `ingress.unprotected_sites`), or a reload that removes a website with an active `accesslock` / maintenance state, when `validate` or `reload` runs, then the core refuses the config with a clear error. *With RFC-0174 the config is refused as before; the two checks lie with the modules `hot_path` and `accesslock`.*
- **AC-5:** *Proxy mode from flags.* Given `schild proxy --listen ADDR --upstream URL`, when it runs, then requests traverse the same pipeline as with a Caddyfile and reach the upstream.
- **AC-6:** *`xcaddy` build.* Given `xcaddy build` with the core, some modules and an external `caddy-dns` provider, then the build succeeds without module-ID collisions (`dns.providers.hetzner` is in no module) and serves sites using `schild`.
- **AC-7:** *Every module alone.* Given, for each module, a build of the core, the module and the modules it needs, when `go list -deps` runs on it, then no other module is in the list but contracts, and the module's tests pass in that build.
- **AC-8:** Dropped with the request placeholders (section 3, "Later").
- **AC-9:** *Standard build is unchanged for operators.* Given the standalone `schild` binary (built with `caddyplugin/standard`) and an existing configuration, when it starts, then every protection, the dashboard, agent API and integration API work as before, and `schild list-modules` shows every Schild module.
- **AC-10:** *A missing module is named.* Given a build without a module, when the configuration has settings for that module, then the load is refused with an error that names the missing module; and a reader whose lookup service is missing degrades as the module table says (e.g. `monitoring` without `geo` shows no country).
- **AC-11:** *No module is left out by mistake.* Given a build with `accesslock` and a `schild.db` that holds access locks, when the configuration does not name `accesslock`, then the module runs and the locks are enforced.
- **AC-12:** *One configuration.* Given a Caddyfile with the global option `schild { … }`, when it is loaded or reloaded, then every setting in it is in force, or the load is refused and names the setting. A value that is set there cannot be changed in the dashboard or over the agent API.
- **AC-13:** *Data path and management path never touch.* Given a configuration whose management address equals an address of an HTTP server, then `Validate()` refuses it; and given a running gateway, no handler of the data path answers on a management listener and no management handler answers on an operator listener.
- **AC-14:** *Memory limit.* Given the standalone binary without `GOMEMLIMIT` in the environment, then the limit in force is Schild's (`ADR-0003`), not Caddy's 90 %; and an `xcaddy` build applies the same limit in `Provision`.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:**
  - Management listeners (`dashboard`, `agentapi`, `integrationapi`, `metrics`) remain strictly separate from operator HTTP traffic listeners (`ADR-0007`), and never share a socket through Caddy's listener pool.
  - Caddy's admin endpoint is **never** exposed on TCP by default in standalone `schild`; it binds to a local Unix domain socket (`0600`) inside `<dataDir>`, matching the current control-socket trust boundary.
  - No new personal data is collected or persisted; the configuration schema and data-minimization guarantees (`ADR-0008`) remain unchanged.
- **Hot-path impact:**
  - The gate collects its stages once per config load, not per request. Per request: atomic pointer swaps for rules/policies, zero synchronous SQLite writes, bounded WAF concurrency and timeouts (`ADR-0002`, `ADR-0003`).
- **Failure mode & rollback:**
  - Failed config reloads fail closed and keep the last valid running config and its state.
  - Migration executes incrementally (phase 1 -> 5).
- **Threat model (Tier 3):**
  - *Threat 1 — Unauthorized Caddy Admin API access:* An attacker on the host or network could POST a Caddy config removing the `schild` directive, or call a host command. **Mitigation:** Bind admin API to a mode-`0600` Unix socket owned by the `schild` service user (never TCP by default; the `admin.api.schild_*` routes answer `403` on TCP), and enforce fail-closed backend protection in the core's `Validate()`.
  - *Threat 2 — Reload bypass of active Access Lock / Maintenance:* An operator or automation pushes a Caddyfile reload dropping a locked site block. **Mitigation:** the core compares active locked websites from the running state during `Validate()` and rejects reloads that drop or unprotect them.
  - *Threat 3 — State corruption / double SQLite handles during reload:* Concurrent old and new Caddy configs opening the same `schild.db`. **Mitigation:** every pool is keyed by the data directory, so old and new config share one state and one SQLite handle.
  - *Threat 4 — Plugin module-ID collision in `xcaddy` builds:* Importing Schild collides with third-party DNS or HTTP modules. **Mitigation:** Schild modules register only `schild`-namespaced IDs and none of them carries `caddy-dns/hetzner/v2` (verified by `dns_isolation_test.go`).
  - *Threat 5 — A protection silently missing:* A config that does not name `accesslock` would leave stored locks unenforced. **Mitigation:** every module of the build runs, named or not (AC-11). *Accepted:* who builds Caddy without a module does not have its protection, and schild does not check for it. The released binaries have all modules.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`mise run //contract:test:vectors` for `ingress-order` and the configuration schema)
  - [ ] Go architecture, unit, lifecycle & race tests (`mise run //gateway:test`, `mise run //gateway:test:race`)
  - [ ] Every module alone: a build of the core, the module and what it needs, with the module's tests (AC-7)
  - [ ] `xcaddy` integration build test (the core alone and `caddyplugin/standard`, each alongside a third-party `caddy-dns` module in CI)
  - [ ] Standalone CLI & reload regression tests (`schild run`, `reload`, `validate`, `--adapter schild`, host subcommands)
  - [ ] System / soak test (`tests/testlab/` verifying zero-downtime reload under load)
- **Living Feature Spec(s) to update:** `specs/features/ingress-and-proxy.md` (`FEAT-01`), and the code location notes of every spec whose capability becomes a module
- **Architecture docs to update:** `gateway/ARCHITECTURE.md` (layout, import rules, how modules find each other)
- **German user docs to update:** `docs/gateway/` (installation, Caddyfile setup, moving from `schild.yaml` to a Caddyfile, reload commands, `xcaddy` guide)
- **ADRs created or superseded:** Supersede `specs/adr/0014-embedded-caddy-ingress-runtime.md` with a new ADR documenting the Caddy-first runtime and Schild as a set of Caddy modules.

## 7. Progress

State of the branch `rfc/schild-core-caddy-module`. Phases 1 to 3 are built here; phase 4 is under way, phase 5 follows.

**Phase 1 — Caddy-first runtime**

- [x] One `Start` and `Stop` for the binary and the plugin
- [x] `--adapter schild`, with the admin API on a mode-`0600` socket in the data directory
- [x] State keyed by the data directory; a reload keeps it, a failed reload changes nothing
- [x] Logging through Caddy
- [x] Host commands registered with Caddy (`caddycmd.RegisterCommand`), and those for a running gateway on the admin socket (`admin.api.schild`)
- [x] Every load of a Caddyfile goes through Caddy and is checked by the `schild` module (`schild reload`, the dynamic routes)
- [x] `cmd/schild` on `caddycmd.Main()`: `--config` and `--adapter` filled in, the data directory and the gateway lock before Caddy opens its admin socket, memory limit, preflight, `SIGHUP`, leaving traffic at a stop
- [x] A website without protection (AC-4) or on an address Schild opens for itself (AC-13) is refused at start, reload and validate with `--adapter schild`; for `xcaddy` see open question 4

**Phase 2 — Remove the dual path**

- [x] `caddymod.Bind`, `BindConns`, `BindGroup`, `App.Run`; the tests of `internal/app` start through Caddy and the module
- [x] The control socket
- [x] The reload code of its own, `schild ingress reload` and `load`, and the stored copy `sent.caddyfile`. A start and a reload put the dynamic routes behind the Caddyfile

**Phase 3 — Layout**

- [x] A rule that names a package that is gone fails (`TestNamedPackagesExist`)
- [x] `internal/core`, `internal/feature`, `internal/lib` and `internal/host`; no code changed but the counters of `clientip`, which went to the gate
- [x] `cluster`, with its step in phase 4

**Phase 4 — Modules**

- [x] The contracts between the core and its modules (`core/modules` for what the core asks any module, `feature/<name>` for what one feature fulfils), `caddyplugin/standard`, and a setting whose module is missing is refused by name (AC-10)
- [x] `integrationapi`: `schild.integrationapi`, with its listener and its routes of the agent API; import rules in `arch_test.go`
- [x] Each module brings its commands (`impl/command_*.go`, registered in `caddymodule`). The others lie next to what they are about, and `cmd/schild/commands.go` lists them: `preflight` in `feature/preflight`, `ingress` in `core/caddy_config/ingress_command`, `status` and `health` in `feature/status_command`, `audit` in `feature/audit_log`, `front` and `logcheck` below `host/`
- [x] `schild init` is `feature/setup_wizard`, a feature of commands only. Only the `schild` binary has it: the steps it prints are about `schild.service`
- [x] `geo` brings its lines of `schild preflight` (`modules.HasPreflightLines`)
- [ ] `integrationapi`: what `internal/core` still does for it (`core/modules/for_now.go`), with each feature that becomes a module
- [x] Every module in the shape of `export` (`gateway/CODING_GUIDELINES.md`, section 8), one commit for each
- [ ] `waf_crowdsec` in the shape of `export`, the last one in the list `notYetInShape` in `gateway/feature_shape_test.go`. It no longer knows the engine of `waf`
- [x] `modules.Find` and `modules.All`; `dashboard` and `integrationapi` split into contract and `impl/` (a move)
- [x] `accesslock`: its logic out of `internal/app`; its routes, commands and cluster part; the gate takes it through an interface; `schild.accesslock`
- [ ] The order of the guards, when a second module answers requests itself. Today the gate asks them in the order of their module names, and there is one. RFC-0174 answers it: the order is code in the module `hot_path`, which knows every stage by name
- [x] Every module of the build runs, also when the config does not name it. The core no longer checks whether a missing module would be needed
- [x] The gate refuses requests in a build without `waf` while the group has a rule repository switched on. Since 2026-12-26 the hot path asks `cluster.ValuesInCluster` for that, which reads the records the node keeps. `hot_path.RulesSwitch`, which `storage` answered, is gone
- [x] `allowlist`, `bots`, `crawlers`, `humancheck`, `geo`, `export`, `servercheck`, `dynamic_routes`
- [x] `waf`: contract, `impl/` and `schild.waf`
- [ ] `waf`: the rule exceptions out of `internal/app`; `waf_crs`, `waf_crowdsec` and `waf_local` as modules
- [x] `behaviour` with `blocks`: `schild.behaviour`
- [ ] `behaviour`: its routes out of the dashboard (`behaviour.Rules`), and its settings out of `internal/app`
- [x] The counts of a rate limit stay with it (list "TODO", "Older bugs")
- [ ] TO DISCUSS: the browser check never reacts to an attack wave or to aggressive crawling (list "TODO", "Older bugs")
- [x] `config_sha256` after a reload: the config version is made from the settings that are loaded
- [x] The settings of every module lie in Caddy's JSON (`apps.schild.modules.<name>`), no longer in `schild.yaml`
- [x] A reload with another `data_dir` is refused by name. In a Caddy with the plugin it started a second, empty gateway
- [x] A change of the settings of a module leaves an entry in the audit log, and they lie in the Caddyfile that `schild reload` reads
- [x] Phase 5: the Caddyfile is the only configuration, `schild.yaml` is gone
- [x] B1 to B6, N1 and C1 of `export` (list "TODO", "Findings in `export`")
- [x] `monitoring`: `schild.monitoring`. Without it the gateway counts nothing
- [x] `agentapi` and `dashboard`: `schild.agentapi`, `schild.dashboard`.
- [ ] `agentapi` and `dashboard`: `SchildCore.ForAgentAPI` and `ForDashboard` go; whether the pages the agent API and the integration API share with the dashboard stay in it
- [x] What only features need of each other out of `core/modules`, into the feature that offers it (`TestCoreHoldsOnlyItsOwnContracts`)
- [x] The cluster, last
- [ ] `monitoring`: `SchildCore.ForMonitoring` goes, when the gate and the disk budget are asked another way
- [x] What is left of `internal/app` to the top level of `internal/core`
- [ ] The dashboard shows a missing module and does not let anyone switch it on. Settings stored in `schild.db` for `crawlers`, `humancheck` or `allowlist` have no effect today when the module is missing, and nothing says so
- [ ] Every module tested in a build of the core and what it needs (AC-7), and a picture of which module needs which
- [x] Modules live as long as their config: loaded with `ctx.LoadModule`, only small state in a `StatePool`; the integration API shares its port over a reload and lets running calls end
- [ ] A reload that changes which modules run is refused: the dashboard, the agent API and the group ask for the routes and shared values once, at the start
- [ ] TO DISCUSS: how an `xcaddy` build picks single modules. They lie in `internal/`, which Go lets no other module import, so today it is the core alone or `caddyplugin/standard`. A public package for each module that only imports it would do

**Around it**

- [x] systemd unit, container image and quickstart read the Caddyfile; the quickstart has run with Docker
- [x] The packages and the install scripts: `mise run //gateway:package:test` passes on Debian 12 and 13, Ubuntu 22.04 and 24.04 (2026-12-25)
- [x] The test lab and the measurement harnesses write a Caddyfile; the group harness has run
- [x] The stacks of the test lab with the Caddyfile: smoke of t0 and t1, the agents and every dashboard in the browser pass (2026-12-25). The lab chain is left out (D72)
- [x] User docs, changelog. The old and the new keys stand side by side there; nothing translates an old file
- [x] Feature specs, `ARCHITECTURE.md`, ADR-0018 for the runtime. ADR-0014 stays in force for the order of the directive and the refusal of unprotected backends

**The command line after phase 1** (a clean cut: the old forms are refused, not translated)

| Before | After |
| --- | --- |
| `schild run [-config FILE]` | `schild run [--config FILE]` |
| `schild run -data DIR` | `SCHILD_DATA_DIR=DIR schild run …` |
| `schild run -check` | `schild preflight [--config FILE]` |
| restart after a change of the settings | `schild reload [--config FILE]` (a setting that only a start reads is refused by name) |
| `<data>/control/schild.sock` | `<data>/caddy-admin.sock` |
| log lines on stdout | log lines of Caddy on stderr, logger `schild` |

Caddy takes the file and its adapter from flags only, so the binary `schild` completes `run`, `start`, `stop`, `reload`, `validate` and `adapt`: without `--config` it is `$SCHILD_CONFIG`, else `/etc/schild/Caddyfile`, and a Caddyfile gets `--adapter schild`. Flags that are given stay as they are. A Caddy built with `xcaddy` needs both flags. `SIGTERM` stops and `SIGHUP` reads `rules.d` again, as before. All host commands keep their names and flags. The docs write every flag with two dashes, as Caddy does; the host commands take one dash as well.

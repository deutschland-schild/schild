# Gateway Architecture

How `gateway/internal/` is put together, why the boundaries are where they
are, and what the automated checks enforce. For the rules behind it, see
[CODING_GUIDELINES.md](CODING_GUIDELINES.md). For the day-to-day module map
and fast feedback loop, start at [AGENTS.md](AGENTS.md).

## 1. The layout

`gateway/internal/` is laid out by what a package is for. The target is
[RFC-0153](../specs/rfcs/0153-schild-core-caddy-module.md): a core every build
needs, and features that can be left out. Every feature but `waf_crowdsec`,
`setup_wizard`, `preflight` and `status_command` is a Caddy module.

| Folder | What lies there |
| --- | --- |
| `core/` | The wiring root, and what every feature needs: the config of Caddy for one application and the modules of the build (`caddymodule`), how a Caddy module finds the gateway of its config (`gateway_of_config`), the way of a config to Caddy with the checks of a Caddyfile and `schild ingress validate` (`caddy_config`), the commands for a running gateway (`host_commands`), and what the core and its modules know of each other (`modules`) |
| `feature/` | One folder for each capability. `hot_path` is the way of a request: the pipeline (`impl/request_path`), who sent a request and for which website (`impl/attribution`), the limits of requests, bodies, connections and memory and the waiting page (`impl/admission`), and several checks of one request (`impl/recheck`). Protections wired into the gate: `accesslock`, `allowlist`, `behaviour` (with the blocks for all websites), `blocked_addresses` (the blocks for one website), `crawlers`, `humancheck`. Management APIs on their own listeners: `dashboard` (`/api/v0`), `agentapi` (`/agent/v0`), `integrationapi`. The others: `audit_log` (who changed what), `bots`, `cluster` (this gateway as a node of its group), `dynamic_routes`, `events` (writes what happened), `export`, `geo`, `jobs` (what is done once per period, in a group by one gateway for all), `metrics` (the counters for Prometheus), `monitoring`, `preflight` (`schild preflight` and the checks of `schild run`, commands only), `released_clients` (whom the operator let in again), `servercheck`, `setup_wizard` (`schild init`, commands only), `status_command` (`schild status` and `schild health`, commands only), `storage` (`schild.db`; `storage/store`: SQLite, `storage/retention`: what deletes old data, `storage/diskbudget`: the space on the disk), `waf`, `waf_crowdsec` |
| `lib/` | Libraries that know neither the gateway nor a feature: `background_loops`, `blockpage`, `body_temp`, `buildinfo`, `clientip`, `config_defaults`, `decide`, `own_listener`, `pagekit`, `passhash`, `pathtpl`, `php_form`, `process_log`, `ratelog`, `redact`, `uaclass`, `useragent`. State of a gateway belongs to the core or to a feature; what a library keeps belongs to the whole process, such as the open listeners of `own_listener` |
| `host/` | What runs outside the gateway: `nftfw`, `logcheck`, `failopen` (`schild front`). The server check and its agent lie in `feature/servercheck` |
| `apptest/`, `tools/` | Helpers for tests and builds |

`internal/feature/hot_path/impl/request_path` is the request path proper: it drives one HTTP request through
attribution, limits, the timed WAF phases, the decision and the hand-over to
the reverse proxy. `internal/core` is the **explicit wiring root**: it loads
configuration, constructs every component and runs the
background loops. Caddy starts it: `caddyplugin` holds the app module `schild`,
which checks a config in `Provision`, starts `internal/core` in `Start`, keeps it
across reloads in a pool keyed by the data directory, and hands the module
`schild.hot_path` to the other Caddy modules of the config. The `schild` binary is Caddy's command line with this
module compiled in. No protection imports
`internal/core`; features are handed to the wiring root, never the other way
round.

## 2. How a request travels

Caddy terminates HTTP and calls the module `http.handlers.schild`
(`feature/hot_path/caddymodule`), which takes the gate from the module `schild.hot_path` of
its config. The gate outlives a reload; which features it asks belongs to the config
(`HotPathService.Connect`, `TakeOver`).
Inside `Gate.Serve` the request moves through these stages:

1. **start** — health endpoints, re-check bookkeeping, the client and the website
   (`attribution`) and the `requestState`. After guardStop the request takes its place in the
   `admission`.
2. **guardStop** — the stages before any WAF work, in this order: the access
   lock, the endpoints of the browser check, the crawler policy, the addresses
   blocked for the website, the blocks and rate limits of `behaviour`, the
   browser check.
3. **allowBypass** — an allowlist level may skip the WAF entirely.
4. **evaluate** — the hard limits, room for the body and its guard, then the
   inspection of the module `waf`: the two timed Coraza phases through
   `EvalLimits`, with bounded slots (`MaxConcurrent`, `MaxHeavy`), a per-client
   share, a memory budget and an evaluation timeout. The module says with a typed
   error why it could not inspect a request, and the gate answers 503 or 400:
   never a pass.
5. **decideRequest** — `lib/decide` turns the matched rule ids into an
   outcome (observe, challenge, block) and stop policies write the block page.
6. **handover** — the body hand-over and forwarding to `next`.

What a feature does in these stages lies in its `impl`. The gate calls it through the one
interface `CalledFromHotPath` in the top package of the feature
(`called_from_hot_path.go`), and the hot path imports nothing else of it. A search for the name
shows everything that runs with a request. `events` has one too: it draws the number of an
incident, because it stands on the block page. The counters come from `metrics`.

After the answer the listeners learn what became of the request (`FinishedStage`):
`monitoring`, `events`, `waf` for the hits of its rules, and the counters of the hot path itself. They have no order among them
and still run inside the request, so what they write goes through a queue. Each gets the same
`FinishedRequest`. Only the gate fills it: a stage returns its result, and the gate enters it.
Whether an event is written the gate decides as well (`Logged`). What the gate needs on the
way and nobody else may see lies in the private `requestState`. A request that is checked more
than once is one `FinishedRequest` all the same (`impl/recheck`).

Every stage reads compiled state from atomic pointers. A rule swap builds a
new immutable instance in the background and swaps it atomically; a request
in flight keeps the instance it started with and is never dropped.

## 3. Lifecycle interfaces (no `init()` magic)

Caddy registers modules with `init()`. Schild does not: in `internal/core`,
the protections and `internal/core/modules` a bare `func init()` is forbidden,
so a dependency is always traceable with "Go to Definition". The wiring root
constructs components and registers them explicitly in `core.NewGateway` through
these interfaces (`internal/core/lifecycle.go`):

- `Component` — `Name() string`, the base of everything registered.
- `LoopRunner` — `Run(ctx context.Context)`: a long-lived background loop.
  `Gateway` starts it through `lib/background_loops`, which recovers a panic, logs the
  stack and restarts the loop after a pause; shutdown is context cancellation.
- `Starter` — `Start(ctx context.Context)`: a component that spawns its own
  background work and returns immediately.
- `Reloadable` — `Apply(ctx, cfg)`: reacts to runtime configuration in the
  order **build new → validate → swap → cleanup**. Long-lived counters and
  learning state live outside the reloadable snapshot.
- `Cleaner` — `Cleanup() error`: releases resources at shutdown, in reverse
  registration order; one error is logged and does not stop the others.

A module offers management endpoints by returning them: `DashboardEndpoints()`,
`IntegrationEndpoints()` and `AgentEndpoints()` return a list of the type `Endpoint`
of that API. The API collects them and knows no single module.

`caddyplugin` and the package `caddymodule` of a module keep the Caddy-style `init()` calls because they only register with Caddy.

**Modules.** A feature that a build can leave out is a Caddy module
`schild.<name>` (RFC-0153, phase 4). `caddyplugin/standard` lists them all, and
the `schild` binary imports it.

- *Lifetime.* The Caddy app `schild` loads the modules as its guests with every
  config, a reload included. The new instances take the place of the old ones once
  Caddy has started the config (`internal/core/modules.go`), and the old ones stop
  after that. During a reload both have their port open
  (`own_listener.Listen` and `own_listener.StopServer` in `lib`). That no two listeners
  of a config have the same address is checked by the core
  (`internal/core/own_listeners.go`).
- *Four steps until a module works.* The core takes each step with every module before
  it begins the next. An error in one of the first three refuses the whole config: a
  start ends with it, and at a reload the running config and its modules stay in force.

  | Step | What the module does | Knows other modules | May refuse |
  | --- | --- | --- | --- |
  | `Build` | makes the service from its settings | no | yes |
  | `Connect` (`modules.ConnectsToOthers`) | looks up the modules it needs and keeps them; it only wires | yes | yes |
  | `Load` (`modules.LoadsStoredState`) | reads what it has stored into memory | yes | yes |
  | `Start` | begins background work and opens listeners | yes | no |

- *The order of start and stop.* Every module names a `StartSlot` and a `StopSlot`, and
  the core orders the modules by them alone. A service without one is refused after
  `Build`. The entries stand in their order in
  [slots.go](internal/core/modules/slots.go):

  | | Order |
  | --- | --- |
  | `StartSlot` | `Storage`, `AuditLog`, `Events`, `Cluster`, `Monitoring`, `Listeners`, `Features` |
  | `StopSlot` | `Features`, `Events`, `Listeners`, `Cluster`, `Monitoring`, `AuditLog`, `Storage` |

  Listeners take events or requests, such as `export`. Features are everyone else. `Load`
  runs in the order of `StartSlot` too. The background loops of the gateway itself are no
  module: the core ends them after `StopSlotEvents` (`Gateway.stop`). TEMPORARY (RFC-0174). When the gateway ends,
  `modules.AnswersCalls` comes before any module stops, so that a running call still
  stores what it changes. At a reload the new modules start before the old ones stop, and
  nobody waits for the old listeners, which may still send what they have.
- *Leaving the traffic.* When the process is about to end, the core calls
  `modules.LeavesTraffic` before Caddy stops its apps, and the stop goes on when it returns.
  `cluster` answers the balancer with 503 from then on and serves on for
  `cluster.drain.delay_s`. A reload calls nobody.
- *Settings that need a restart.* A factory names them with
  `modules.HasStartOnlySettings`, and the core refuses a reload that changes one.
- *Who this gateway is in its group* says `cluster.Identity`, which a module gets from
  `cluster.HasGroup` in its `Connect`. The gateway joins its group when `cluster` makes its
  state, in the `Build` of the first config. The node opens in `Load`, where a port that is
  taken refuses the config, and takes part from `Start` on. A reload changes nothing of it.
- *Background loops of a module* run in a `background_loops.BackgroundLoops` that the
  service holds itself: `Start` begins them, and `Stop` ends them and waits. So they end in
  the slot of their module, and no one else has to know them. A loop that goes on over a
  reload lies in the state that survives it, which counts the configs that run: the last
  one ends the loop.
- *The config that came into force.* The core tells the module that implements
  `modules.RecordsAppliedConfig` which `schild.yaml` and which Caddyfile run now, after a
  start and after each reload. `audit_log` writes `config.apply` from it. An error is
  logged, and the config runs.
- *Changes wait during a reload.* A service whose changes must not fall between the check
  of a config and its swap implements `modules.PausesChangesDuringReload`, as `accesslock`
  does: a website must not be locked after the check has found it open. The core calls
  `PauseChanges` before the checks and `ResumeChanges` after the swap or the refusal, however
  the reload ends. A change in between waits and is not refused, and requests are
  answered as before.
- *The config of Caddy.* It always goes the same way
  ([core/caddy_config](internal/core/caddy_config/doc.go)), at a start, at every reload and
  in a command that only checks. A factory sets its own part with
  `modules.ChangesCaddyConfig` and refuses a config with `modules.ChecksCaddyConfig`.
  Every module changes before the first one checks, so a check sees the config as it will
  run, and `schild.hot_path` refuses it when a site lost the handler `schild`. The core sets
  the admin API last. Both hooks are on the factory, because no service exists while a
  config is checked. The rules themselves lie in `impl/for_caddy_config.go` of each
  feature: `hot_path` keeps every backend behind `schild`, `cluster` shares the
  certificates, `accesslock` keeps the routes of a locked website. A Caddy built with the
  plugin can run sites that schild does not know. For such a config a factory is only asked
  whether it may be loaded now (`modules.ChecksUnknownSites`).
- *What survives a reload* is a small value called `...State` in a
  `state_pool.StatePool` of the package `caddymodule`. The core gives it back
  when the config ends ([CODING_GUIDELINES.md](CODING_GUIDELINES.md), section 9).
  Never keep more there.
- *What is stored* belongs to the module `schild.storage`. It opens `schild.db` in its
  `Build` and closes it when the last config ends. The core opens no database and hands none
  on: a module finds the storage in `Connect` and reads what it has stored in `Load`. Factories
  and commands that need stored data before any `Build` read it with
  `storage.OpenForReading`, which changes no file. The gateway does not start without this
  module, and the error names the module that needs it.
- *What the core asks any module* lies in `core/modules`: `reload.go` holds
  what a reload asks. `SchildCore` has nothing for a single feature: who needs the
  database, the audit log, the events or the counters finds their module in `Connect`.
- *Settings people change while the gateway runs* belong to the module they are for. One that
  changes settings of `schild.yaml` implements `modules.ChangesSettings`, and puts a change
  in force with `SchildCore.UpdateSettings`. Afterwards it calls `RecordSettings` of the
  storage, which keeps the log of settings behind the charts.
- *What a build lacks and its group has.* A gateway shares the settings and tables of a module
  it was built without all the same. The storage names them (`cluster.SharesForAbsentModules`),
  because they lie in `schild.db`. Without `schild.waf` it also answers whether the group
  switched the rules on (`hot_path.HasRulesSwitch`): then no request passes.
- *What only one feature can fulfil* lies in the folder of that feature, also when the
  core or the gate asks it: `feature/waf` how a request is inspected, `feature/bots` the
  bot catalogue, `feature/dashboard`, `feature/agentapi` and `feature/integrationapi`
  the endpoints others add, `feature/jobs` the work a module wants done once per
  period, `feature/cluster` what a module shares with its group (each says it in its
  `impl/for_cluster.go`, and `cluster` names no feature but the storage, the events, the audit
  log and the hot path), `feature/preflight` what a
  module checks before a start (its `impl/for_preflight.go`), `feature/monitoring` what it
  wants to know of the server itself (`servercheck` answers in `impl/for_monitoring.go`).
  `TestCoreHoldsOnlyItsOwnContracts` refuses such a type in `core/modules`.
- *Every module has the same parts:* the folder is its contract, or only a package
  comment when it has none, `impl/` holds the code, and `caddymodule/` registers
  it. A module with settings has `config/` as well. `waf_crowdsec` does not have
  these parts yet (RFC-0153).
- *Settings.* They lie in Caddy's JSON at `apps.schild.modules.<name>`, not in
  `schild.yaml`. Caddy fills them into the factory, `Provision` sets the defaults and
  `Validate` refuses wrong values. Every module of the build runs: one that is not
  in the JSON runs with its defaults (`caddymodule.WithAllModules`).
- *Finding each other.* A module says what it brings by implementing these
  interfaces. A service that needs another one has a method `Connect`, which the core
  calls once after every module was built. There `modules.All` finds every module that
  does. `modules.FindRequired` finds the one, and a build without it is refused.
  The app module `schild` requires `schild.hot_path` and `schild.storage` this way before the
  gateway starts, because nothing else checks the requests, and nothing is kept without the
  storage. `modules.FindOrAbsent` finds the one or returns the value for "not there", which the
  package of the interface offers and which does nothing, such as `cluster.Alone`.
- *Without its module* a feature does not run. Only a build can lack one, a config
  cannot leave it out. The core does not look for what is stored and would need the
  missing module, such as an access lock. Settings of a module that the build lacks are
  refused by Caddy, which names the module.

## 4. Hot-path discipline

- **Zero allocation where it counts.** One `requestState` per request,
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

- **Import boundaries** (`TestArchitectureImportBoundaries`): a protection
  never imports `internal/core` or another protection; a hot-path package never imports
  `store` or a management API;
  a management API never imports a protection (it reaches them
  only through consumer-side interfaces and DTOs wired in `internal/core`;
  `legacyManagementFeatureImports` is empty and stays empty).
- **No rule without its package** (`TestNamedPackagesExist`): the rules name
  their packages one by one, each has to exist, and every folder of `feature/`
  is in a list. `notYetModules` keep no rule until phase 4 of RFC-0153.
- **Modules can be left out** (`TestModuleImports`): only
  `caddyplugin/standard` imports a module, a module imports of other features
  the contracts only and not `internal/core` itself, and only its package `caddymodule` imports Caddy.
  `moduleImportsForNow` lists the exceptions and what ends each.
- **The core imports no feature** (`TestCoreImportsNoFeature`), without an exception. The rule
  is about the code: the tests of `internal/core` run a whole gateway with its features.
- **The hot path imports contracts only** (`TestHotPathImportsContractsOnly`): of every other
  feature the top package, and nothing below it. The contract of the hot path itself names only
  the two features whose type stands in `RequestFacts`, `geo` and `allowlist`.
- **`CalledFromHotPath` is the only way** (`TestCalledFromHotPathIsTheOnlyWay`): the interface lies
  in `called_from_hot_path.go` in the top package of a feature, and no folder has the name
  `for_hot_path`. No rule about imports keeps the code behind it from the database, because it lies
  in `impl`: that is for the review.
- **No stage is missing by accident**: `caddyplugin/standard` tests that the connected hot path
  has every module it asks, and `caddyplugin/without_crawlers` that a build without one
  module passes that stage alone.
- **No `init()`** in `internal/core`, the protections, the modules or `core/modules`
  (`TestNoInitInFeaturesOrApp`).
- **No `fmt.Print*`** in `request_path`, `core/modules` or a protection
  (`TestNoFmtPrintInFeaturesOrGate`).
- **No `time.Sleep`** in `core/modules` or a protection
  (`TestNoTimeSleepOnHotPath`).

[quality_test.go](quality_test.go) computes a scorecard (largest files,
cyclomatic complexity, internal fan-out) and ratchets it:

- **`TestCodeQualityRatchet`** — strict limits for `internal/core/modules`
  (complexity ≤ 15, function length ≤ 80 lines) and global budgets locked at
  `0 / 0 / 0`: 0 files over 700 lines, 0 functions over 150 lines and 0
  functions with cyclomatic complexity above 25. Never raise them.
- **`TestCodeQualityReport`** prints the scorecard for reviewers
  (`go test -v -run TestCodeQualityReport .`).

## 6. Developer feedback loops

```sh
make help             # every target, with a one-line description
make gateway-unit     # fast unit tests: go test -short on all internal/... except internal/core (< 15 s)
make gateway-test     # vet (dev and release tags) + the full suite, internal/core split across processes
make test             # contracts + every Go module + component tests (short mode)
```

`gateway-unit` skips `internal/core` on purpose: those tests start real
gateways and measure time windows, so they run in `gateway-test` as
`APP_TEST_PROCS` processes (see [component.mk](component.mk)). Use
`gateway-unit` while editing, `gateway-test` before a commit.

## 7. Where to look first

| Topic | File |
| --- | --- |
| Rules for contributors | [CODING_GUIDELINES.md](CODING_GUIDELINES.md) |
| Request pipeline | [internal/feature/hot_path/impl/request_path/gate.go](internal/feature/hot_path/impl/request_path/gate.go) |
| The gate and its features in one config | [internal/feature/hot_path/impl/hot_path_service.go](internal/feature/hot_path/impl/hot_path_service.go) |
| What a feature can do with a request | [internal/feature/hot_path/answer.go](internal/feature/hot_path/answer.go), [inspection.go](internal/feature/hot_path/inspection.go), [finished_request.go](internal/feature/hot_path/finished_request.go) |
| What becomes of a finished request | [internal/feature/monitoring/impl/for_hot_path.go](internal/feature/monitoring/impl/for_hot_path.go), [internal/feature/events/impl/for_hot_path.go](internal/feature/events/impl/for_hot_path.go) |
| How many requests and bodies at once | [internal/feature/hot_path/impl/admission/admission.go](internal/feature/hot_path/impl/admission/admission.go) |
| What the rules do with a request | [internal/feature/waf/impl/request_inspection/inspector.go](internal/feature/waf/impl/request_inspection/inspector.go) |
| What the gate asks its modules | [internal/feature/hot_path/impl/request_path/model.go](internal/feature/hot_path/impl/request_path/model.go) (`Modules`) |
| Lifecycle interfaces | [internal/core/lifecycle.go](internal/core/lifecycle.go) |
| Wiring root | [internal/core/doc.go](internal/core/doc.go) |
| Caddy handler and directive | [internal/feature/hot_path/caddymodule/handler.go](internal/feature/hot_path/caddymodule/handler.go) |
| Config of Caddy for one application | [internal/core/caddymodule/caddymod.go](internal/core/caddymodule/caddymod.go) |
| Caddyfile of the operator | [internal/core/caddy_config/doc.go](internal/core/caddy_config/doc.go) |
| WAF engine and rule sets | [internal/feature/waf/impl/engine/instance.go](internal/feature/waf/impl/engine/instance.go) |
| One feature, start to finish | [internal/feature/crawlers/impl/crawlers_service.go](internal/feature/crawlers/impl/crawlers_service.go) |
| Boundaries and ratchets | [arch_test.go](arch_test.go), [quality_test.go](quality_test.go) |

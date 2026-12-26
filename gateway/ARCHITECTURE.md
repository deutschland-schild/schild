# Gateway Architecture

How `gateway/internal/` is put together, why the boundaries are where they
are, and what the automated checks enforce. For the rules behind it, see
[CODING_GUIDELINES.md](CODING_GUIDELINES.md). For the day-to-day module map
and fast feedback loop, start at [AGENTS.md](AGENTS.md).

## 1. The layout

`gateway/internal/` is laid out by what a package is for: a core that is mechanism only, and
features that a build can leave out.

| Folder | What lies there |
| --- | --- |
| `core/` | Mechanism only: what runs a gateway, whatever its modules do. `internal/core` itself takes the modules through their steps, opens `health_listen`, and puts a reload in force. Below it lie what the core and its modules know of each other (`modules`), the config of Caddy for one application and the modules of the build (`caddymodule`), the way of a config to Caddy with the checks of a Caddyfile and `schild ingress validate` (`caddy_config`), how a Caddy module finds the gateway of its config (`gateway_of_config`), what outlives a reload (`state_pool`), the commands to a running gateway (`host_commands`) and the command line (`command_line`) |
| `feature/` | One folder for each capability, see below |
| `lib/` | Libraries that know neither the gateway nor a feature: `background_loops`, `blockpage`, `body_temp`, `buildinfo`, `clientip`, `config_defaults`, `decide`, `listenaddr`, `own_listener`, `pagekit`, `passhash`, `pathtpl`, `php_form`, `problem`, `process_log`, `ratelog`, `redact`, `tlslisten`, `uaclass`, `useragent`. State of a gateway belongs to the core or to a feature; what a library keeps belongs to the whole process, such as the open listeners of `own_listener` |
| `host/` | What runs outside the gateway: `nftfw`, `logcheck`, `failopen` (`schild front`). The server check and its agent lie in `feature/servercheck` |
| `apptest/`, `tools/` | Helpers for tests and builds |

The features:

| Kind | Folders |
| --- | --- |
| The way of a request | `hot_path`: the pipeline (`internal/request_path`), who sent a request and for which website (`internal/attribution`), the limits of requests, bodies, connections and memory and the waiting page (`internal/admission`), and several checks of one request (`internal/recheck`) |
| What decides about a request | `accesslock`, `allowlist`, `behaviour` (with the blocks for all websites), `blocked_addresses` (the blocks for one website), `crawlers`, `humancheck`, `waf` |
| What others are built on | `storage` (`schild.db`; `store`: SQLite, `retention`: what deletes old data, `diskbudget`: the space on the disk), `events` (writes what happened), `audit_log` (who changed what), `metrics` (the counters for Prometheus), `jobs` (what is done once per period, in a group by one gateway for all), `cluster` (this gateway as a node of its group) |
| APIs on listeners of their own | `dashboard` (`/api/v0`), `agentapi` (`/agent/v0`), `integrationapi` |
| Knowledge and reports | `bots`, `certificates` (what of a Caddyfile stands in the way of a certificate), `geo`, `monitoring`, `servercheck`, `export`, `released_clients` (whom the operator let in again), `dynamic_routes` (websites added while the gateway runs) |
| Commands only | `preflight` (`schild preflight` and the checks of `schild run`), `setup_wizard` (`schild init`), `status_command` (`schild status` and `schild health`). Their `caddymodule` registers a command, and they have no service |

`waf_crowdsec` is a part of `waf` in a folder of its own, and no module yet.

Caddy starts everything. `caddyplugin` holds the app module `schild`, which checks a config in
`Provision`, starts `internal/core` in `Start`, keeps it across reloads in a pool keyed by the
data directory, and hands the module `schild.hot_path` to the handlers of the config. The
`schild` binary is Caddy's command line with this module and those of `caddyplugin/standard`
compiled in. An own build can take single modules, and modules from other repositories
([caddyplugin/README.md](caddyplugin/README.md#single-modules)).

**The core imports no feature.** It asks the modules only what any module could answer, through
small interfaces in `core/modules`, and does not know who does. What only one feature can do,
that feature does itself. So the core has no database, no event log and no audit log to hand
on, and it does not know what happens to a request.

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
   lock, the endpoint of the browser check, the crawler policy, the addresses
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

What a feature does in these stages lies in its `internal`. The gate calls it through the one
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
than once is one `FinishedRequest` all the same (`internal/recheck`).

Every stage reads compiled state from atomic pointers. A rule swap builds a
new immutable instance in the background and swaps it atomically; a request
in flight keeps the instance it started with and is never dropped.

## 3. The life of a module

A feature that a build can leave out is a Caddy module `schild.<name>`. `caddyplugin/standard`
lists them all, and the `schild` binary imports it.

**Factory and service.** A module has two objects, because a config can still be refused after
its services were built. The factory (`<Name>ServiceFactory` in `caddymodule`) is the Caddy
module with the settings, and is there before the gateway of a config is. Its `Build` makes the
service (`<Name>Service` in `internal`), which does the work for one config.

**Four steps until a module works.** The core takes each step with every module before it begins
the next. An error in one of the first three refuses the whole config: a start ends with it, and
at a reload the running config and its modules stay in force.

| Step | What the module does | Knows other modules | May refuse |
| --- | --- | --- | --- |
| `Build` | makes the service from its settings | no | yes |
| `Connect` (`modules.ConnectsToOthers`) | looks up the modules it needs and keeps them; it only wires | yes | yes |
| `Load` (`modules.LoadsStoredState`) | reads what it has stored into memory | yes | yes |
| `Start` | begins background work and opens listeners | yes | no |

At the end comes `Stop`.

**The order of start and stop.** Every service names a `StartSlot` and a `StopSlot`, and the core
orders the modules by them alone. A service without one is refused after `Build`. The slots stand
in their order in [slots.go](core/modules/slots.go):

| | Order |
| --- | --- |
| `StartSlot` | `Storage`, `AuditLog`, `Events`, `Cluster`, `Monitoring`, `Listeners`, `Features` |
| `StopSlot` | `Features`, `Events`, `Listeners`, `Cluster`, `Monitoring`, `AuditLog`, `Storage` |

Listeners take events or requests, such as `export`. Features are everyone else. `Load` runs in
the order of `StartSlot` too. When the gateway ends, `modules.EndsCalls` comes before any module
stops, so that a running call still stores what it changes. At a reload the new modules start
before the old ones stop, and nobody waits for the old listeners, which may still send what they
have.

**Finding each other.** A module says what it can do by implementing an interface of
[section 4](#4-what-a-module-can-do-beyond-build). Who needs another module finds it in
`Connect(builtModules modules.BuiltModules)`, and nowhere else:

- `builtModules.FindRequired` finds the one module, and a build without it is refused. The app
  module `schild` requires `schild.hot_path` and `schild.storage` this way before the gateway
  starts: nothing else checks the requests, and nothing is kept without the storage.
- `builtModules.FindOrAbsent` finds the one, or returns the value for "not there". The package of
  the interface offers that value, and it does nothing, such as `cluster.Alone`.
- `builtModules.FindAll` finds every module that does something, such as those with endpoints.

**Every module has the same parts.** The folder is its contract, or only a package comment when
it has none, `internal/` holds the code, and `caddymodule/` registers it. A module with settings has
`config/` as well, and `<name>test/` when the tests of others need something of its code. Go keeps
`internal/` closed for everybody else; six features still have `impl/` in its place
(`stillNamedImpl` in `feature_shape_test.go`). What a module does for one host lies in one file, `internal/for_<host>.go`:
`for_dashboard_api.go`, `for_cluster.go`, `for_preflight.go`. An interface that only one feature
asks lies in the folder of that feature, also when the hot path asks it.

### Settings

- *Of a module* they lie in Caddy's JSON at `apps.schild.modules.<name>`. In a Caddyfile that is the block `<name>` of the global option `schild`, with the same names.
  Caddy fills them into the factory, `Provision` sets the defaults and `Validate` refuses wrong
  values. Every module of the build runs: one that is not in the JSON runs with its defaults
  (`caddymodule.WithAllModules`).
- An operator writes these settings in the Caddyfile, in the global option `schild { … }` with a
  block for each module. `core/caddyfile_settings` reads them by the json tags of the struct, so a
  module has no parser of its own. The tag `caddyfile:"dashboard"` marks a setting that people can
  change in the dashboard.
- *Without its module* a feature does not run. Only a build can lack one, a config cannot leave
  it out. The core does not look for what is stored and would need the missing module, such as an
  access lock. Settings of a module that the build lacks are refused by Caddy, which names the
  module.
- *Settings people change while the gateway runs* belong to the module they are for: it stores
  the changes and applies them where the config says nothing. A value of the config is fixed, and
  the module refuses a change of it (`ErrSetInConfig`). After a change it calls `RecordSettings` of
  the storage, which keeps the log of settings behind the charts.

### State

- *What is stored* belongs to the module `schild.storage`. It opens `schild.db` in its `Build`
  and closes it when the last config ends. A module finds the storage in `Connect` and reads what
  it has stored in `Load`. Factories and commands that need stored data before any `Build` read
  it with `storage.OpenForReading`, which changes no file.
- *What survives a reload* is a small value called `...State` in a `state_pool.StatePool` of the
  package `caddymodule`. The core gives it back when the config ends
  ([CODING_GUIDELINES.md](CODING_GUIDELINES.md), section 9). Never keep more there.
- *Background loops of a module* run in a `background_loops.BackgroundLoops` that the service
  holds itself: `Start` begins them, and `Stop` ends them and waits. So they end in the slot of
  their module, and no one else has to know them. The loops recover a panic, log it and go on
  after a pause. A loop that goes on over a reload lies in the state that survives it, which
  counts the configs that run: the last one ends the loop.

### A reload

- *Lifetime.* The Caddy app `schild` loads the modules as its guests with every config, a reload
  included. The new instances take the place of the old ones once Caddy has started the config
  (`internal/core/modules.go`), and the old ones stop after that. During a reload both have their
  port open (`own_listener.Listen` and `own_listener.StopServer` in `lib`). That no two listeners
  of a config have the same address is checked by the core
  (`internal/core/caddy_config/own_listeners.go`).
- *The config of Caddy* always goes the same way
  ([core/caddy_config](internal/core/caddy_config/doc.go)), at a start, at every reload and in a
  command that only checks. A factory sets its own part with `modules.ChangesCaddyConfig` and
  refuses a config with `modules.ChecksCaddyConfig`. Every module changes before the first one
  checks, so a check sees the config as it will run, and `schild.hot_path` refuses it when a site
  lost the handler `schild`. The core sets the admin API last. Both hooks are on the factory,
  because no service exists while a config is checked. The rules themselves lie in
  `internal/for_caddy_config.go` of each feature: `hot_path` keeps every backend behind `schild`,
  `cluster` shares the certificates, `accesslock` keeps the routes of a locked website, and `waf`
  refuses two different `rules` of one website. `servercheck` warns about log files that Caddy
  does not rotate, and `certificates` refuses `acme_server` and warns about a DNS token. A Caddy
  built with the plugin can run sites that schild does not know. For such a config a factory is
  only asked whether it may be loaded now (`modules.ChecksUnknownSites`).
- *Changes wait during a reload.* A service whose changes must not fall between the check of a
  config and its swap implements `modules.PausesChangesDuringReload`, as `accesslock` does: a
  website must not be locked after the check has found it open. The core calls `PauseChanges`
  before the checks and `ResumeChanges` after the swap or the refusal, however the reload ends. A
  change in between waits and is not refused, and requests are answered as before.
- *Settings that need a restart.* A factory names them with `modules.HasStartOnlySettings`, and
  the core refuses a reload that changes one.
- *The config that came into force.* The core tells the module that implements
  `modules.RecordsAppliedConfig` which settings and which Caddyfile run now. `audit_log`
  writes `config.apply` from it. An error is logged, and the config runs.

### A group and the end

- *Who this gateway is in its group* says `Identity` of `cluster.Cluster`, which a module finds in
  its `Connect`. The gateway joins its group when `cluster` makes its state, in the `Build` of the
  first config. The node opens in `Load`, where a port that is taken refuses the config, and takes
  part from `Start` on. A reload changes nothing of it.
- *What a module shares with the group* it says itself, in its `internal/for_cluster.go`. `cluster`
  names no feature but the storage, the events, the audit log and the hot path.
- *What a build lacks and its group has.* A gateway shares the settings and tables of a module it
  was built without all the same. The storage names them (`cluster.SharesForAbsentModules`),
  because they lie in `schild.db`. Without `schild.waf` it also answers whether the group switched
  the rules off (`hot_path.RulesSwitch`): only then do requests pass that nobody inspects.
- *Leaving the traffic.* When the process is about to end, the core calls `modules.LeavesTraffic`
  before Caddy stops its apps, and the stop goes on when it returns. `cluster` answers the
  balancer with 503 from then on and serves on for `cluster.drain.delay_s`. A reload calls nobody.

### No `init()` magic

Caddy registers modules with `init()`. Only `caddyplugin` and the packages `caddymodule` have one,
because they register with Caddy. Everywhere else in `internal/core` and the features a bare
`func init()` is forbidden, so a dependency is always traceable with "Go to Definition".

A feature offers endpoints by returning them: `DashboardEndpoints()`, `IntegrationEndpoints()` and
`AgentEndpoints()` return a list of the type `Endpoint` of that API. The API collects them and
knows no single module.

The core has one loop of its own: it reports suppressed log lines. `Gateway.Loops`
([gateway.go](internal/core/gateway.go)) starts it at `StartSlotEvents`, and the core ends it after
`StopSlotEvents`.

## 4. What a module can do beyond `Build`

Every factory is a `modules.SchildServiceFactory` and has `Build`, and every service is a
`modules.SchildService` with its slots, `Start` and `Stop`. Everything else is one of the
interfaces below. A module says that it does one with a guard at the end of the file of its
service or its factory, and nobody registers anything. Whoever defines an interface asks it,
but for the last table, where it is the other way round.

The factory is there before the gateway of a config is, so what a command or the check of a
config needs is on the factory. *On* says which of the two has the interface, and the last
column one module that has it.
`TestOverviewOfModuleInterfaces` keeps the tables complete, and the website shows them under
`/developers`.

### Asked by the core

| Interface | On | What for, and when | For example |
| --- | --- | --- | --- |
| `modules.ProvidesSiteBlocks` | factory | Adds websites to the Caddyfile. Before `Build`, at every start and every reload, and in a command that checks | `dynamic_routes` |
| `modules.ChangesCaddyConfig` | factory | Sets its own part of the config of Caddy. Before `Build`, at every start and every reload, and in a command that checks | `cluster` |
| `modules.ChecksCaddyConfig` | factory | Refuses a config of Caddy, or warns. After every module has made its changes, and at a reload once more next to the config that runs | `accesslock` |
| `modules.ChecksUnknownSites` | factory | Refuses a config with sites that schild does not know. Before `Build`, only at a reload of a Caddy that was built with the plugin | `accesslock` |
| `modules.ProvidesOwnListener` | factory | Names the address its service listens on, so that no two are the same. Before `Build`, once the settings are checked | `agentapi` |
| `modules.ChecksOwnListener` | factory | Refuses a listener that would not open, such as one with a bad certificate. Before `Build`, once the settings are checked | `dashboard` |
| `modules.HasStartOnlySettings` | factory | Names the settings a reload must not change. At a reload, before `Build` | `cluster` |
| `modules.ConnectsToOthers` | service | Finds the modules it needs. This is the step `Connect`, once for each config | `export` |
| `modules.LoadsStoredState` | service | Reads what it has stored. This is the step `Load`, once for each config, in the order of `StartSlot` | `allowlist` |
| `modules.ChecksChangedSettings` | service | Refuses the new config when what people changed does not fit it. At a reload, after `Load`, right before the new modules take over | `behaviour` |
| `modules.ComesIntoForce` | service | Prepares what is in force. Between `Load` and `Start` | `behaviour` |
| `modules.TakesRequests` | service | Takes the requests of the websites. `TakeOver` between `Load` and `Start`, `Ready` whenever somebody asks `/readyz` | `hot_path` |
| `modules.RecordsAppliedConfig` | service | Notes which config came into force. After a start and after each reload | `audit_log` |
| `modules.PausesChangesDuringReload` | service | Lets no change of its own happen during a reload. Before the checks, and again after the swap or the refusal | `accesslock` |
| `modules.LoadsSiteBlocks` | service | Says whether its site blocks change right now, and a reload is refused as long as they do. At a reload, before the checks | `dynamic_routes` |
| `modules.HasWebsiteSettings` | service | Says whether a website has settings, for a warning when they are left without one. At a reload that takes a website away | `crawlers` |
| `modules.ReloadsOnSignal` | service | Reads files of the operator again. After `SIGHUP` | `waf` |
| `host_commands.ProvidesHostCommands` | service | Answers commands of the `schild` binary to the gateway that runs. At each command | `accesslock` |
| `modules.LeavesTraffic` | service | Has a balancer send the requests elsewhere. Once, when the process is about to end, before Caddy stops its apps | `cluster` |
| `modules.EndsCalls` | service | Lets the calls on its own listener end. Once, when the gateway ends, before the first `Stop` | `dashboard` |

### Asked by the hot path

| Interface | On | What for, and when | For example |
| --- | --- | --- | --- |
| `CalledFromHotPath` | service | What a feature does with a request, in the file `called_from_hot_path.go` of its top package. Found in `Connect`, called with every request | `accesslock` |
| `hot_path.ProvidesFinishedStage` | service | Listens to the end of every request. The stage is taken in `Connect`, and called after each answer | `monitoring` |
| `hot_path.RulesSwitch` | service | Says without the module `waf` whether the operator wants no rules. Found in `Connect`, called with every request in such a build | `storage` |

### Asked by `cluster`

| Interface | On | What for, and when | For example |
| --- | --- | --- | --- |
| `cluster.ProvidesSharedValues` | service | Values that all gateways of the group share. From `Start` on, whenever the group syncs or compares | `crawlers` |
| `cluster.ProvidesSharedTables` | service | The same for tables of `schild.db` | `allowlist` |
| `cluster.SharesForAbsentModules` | service | Names what the modules share that this build lacks. Together with the two above | `storage` |
| `cluster.ProvidesFollowedKeys` | service | Values that the group shares field by field. In `Connect` | `waf` |
| `cluster.ProvidesGroupExchanges` | service | Calls between the instances of one module on two gateways. Taken in `Connect`, run from `Start` on | `servercheck` |
| `cluster.ProvidesSharedRequests` | service | The single requests, which every gateway keeps for all. In `Connect` | `monitoring` |
| `cluster.ProvidesLocalRulesText` | service | The rules of this gateway alone, to see whether the group runs different ones. From `Start` on, when this gateway tells its state | `waf` |
| `cluster.AddsVitals` | service | How this gateway is doing. From `Start` on, when this gateway tells its state | `monitoring` |
| `cluster.SharedBlocks` | service | The blocks of clients as records of the group. From `Start` on, with each block that comes or ends | `behaviour` |
| `cluster.SharedCounts` | service | The requests that are counted for the whole group. From `Start` on, every second | `behaviour` |
| `cluster.TakesGroupRoutes` | service | Takes a website that was added on another gateway. From `Start` on, for each such record | `dynamic_routes` |
| `cluster.ForgetsErasedClients` | service | Lets go of a client in its memory and its own files. When another gateway erased that client | `released_clients` |

### Asked by the APIs

| Interface | On | What for, and when | For example |
| --- | --- | --- | --- |
| `dashboard.ProvidesDashboardEndpoints` | service | Operations of the dashboard API. When the dashboard opens its listener, in `Start` | `humancheck` |
| `agentapi.ProvidesAgentEndpoints` | service | Operations of the agent API. When its listener opens, in `Start` or later with the switch in the dashboard | `crawlers` |
| `integrationapi.ProvidesIntegrationEndpoints` | service | Operations of the integration API. When its listener opens, in `Start` | `blocked_addresses` |

### Asked by other features

| Interface | On | What for, and when | For example |
| --- | --- | --- | --- |
| `preflight.ProvidesPreflightChecks` | factory | What to check before a start. In `schild preflight` and `schild run`, without a gateway and without settings | `geo` |
| `jobs.ProvidesGroupJobs` | service | Work that is done once per period, in a group by one gateway for all. Taken in `Connect`, run from `Start` on | `humancheck` |
| `events.EventLogObserver` | service | Gets the events this gateway writes. It says so itself in `Connect`, and gets each batch once it is stored | `export` |
| `monitoring.RequestObserver` | service | Gets the requests this gateway served. Found in `Connect`, called with every request | `export` |
| `monitoring.ProvidesOperatingSystemSource` | service | Who knows the operating system of the server. In `Connect` | `servercheck` |
| `monitoring.OperatingSystemSource` | service | The answer of the one above. From `Start` on, in the background and seldom | `servercheck` |

### What a module offers to those who look for it

These interfaces describe the module itself, so no build has two modules with the same one. Another module
finds it in `Connect` and calls it from `Load` on. Most of them are named after the thing itself,
without a prefix.

| Interface | On | What for, and who asks | For example |
| --- | --- | --- | --- |
| `storage.Storage` | service | `schild.db`, open. Nearly every module asks it, and the gateway does not start without it | `storage` |
| `hot_path.HotPath` | service | The state of the request path. The app module `schild`, `cluster`, `waf`, the dashboard and the agent API ask it | `hot_path` |
| `hot_path.UsesTempSpace` | service | How much of the disk the bodies of requests may take while they are read. `storage` asks for its disk budget | `hot_path` |
| `hot_path.PlansTempSpace` | factory | The same before any `Build`. `storage` asks in its preflight check | `hot_path` |
| `hot_path.LimitsBodies` | factory | How large a body may be. `schild logcheck` asks, which has no gateway | `hot_path` |
| `metrics.ProvidesMetrics` | service | The counters to increment. Taken in `Connect` by everyone who counts | `metrics` |
| `events.EventLog` | service | Writes events and incidents. Every module that reports something | `events` |
| `events.ObservableEventLog` | service | Where an `EventLogObserver` says that it is one. Called in `Connect` only | `events` |
| `audit_log.AuditLog` | service | Says who changed what. Every module with changes by people | `audit_log` |
| `audit_log.SharedEntries` | service | The entries for the other gateways of the group. `cluster` asks | `audit_log` |
| `cluster.Cluster` | service | Who this gateway is in its group, and the group | `cluster` |
| `cluster.ProvidesJobsOfGroup` | service | Where the group keeps the notes about its jobs and who may work. `jobs` asks | `cluster` |
| `monitoring.Monitoring` | service | The numbers, the single requests and their settings. The APIs, `bots` and `storage` ask | `monitoring` |
| `monitoring.PlansStorage` | factory | How much space the numbers may take. `storage` asks in its preflight check, before any `Build` | `monitoring` |
| `geo.ProvidesDatabaseSource` | service | Where the geo database comes from. The overview of the dashboard asks | `geo` |
| `bots.Bots` | service | The catalogue of the bots. `crawlers`, `humancheck`, `monitoring`, `behaviour` and the APIs ask | `bots` |
| `waf.Rules` | service | The settings of the rules in force. The APIs and `storage` ask | `waf` |
| `waf.Inspections` | service | How long the inspections take, and how many run at once. The APIs and `monitoring` ask | `waf` |
| `waf.LimitsEvaluation` | factory | How long the rules may take for one request. `schild logcheck` asks, which has no gateway | `waf` |
| `ruleset.RuleRepositories` | service | The rule repositories and their settings. The dashboard and the agent API ask | `waf` |
| `ruleset.RuleExceptions` | service | The exceptions from rules. The three APIs ask | `waf` |
| `behaviour.Blocks` | service | The blocks of clients. The dashboard and the agent API ask | `behaviour` |
| `behaviour.Rules` | service | The scenarios, limits and waves. The dashboard and the agent API ask | `behaviour` |
| `behaviour.KeepsSettings` | service | The changed settings of the module. `storage` asks for the log of settings | `behaviour` |
| `behaviour.EndsBlocks` | service | Ends the blocks of an address that becomes an own one. `allowlist` asks when its entries change | `behaviour` |
| `behaviour.ReleasesIncidents` | service | Ends a block for the owner of a website. Its own endpoint of the integration API asks | `behaviour` |
| `allowlist.EditsAllowlist` | service | The own addresses, for those who change them together with something else. The dashboard asks, others only read | `allowlist` |
| `allowlist.OperatorEntries` | service | The own addresses of the operator. Its own endpoints of the dashboard ask | `allowlist` |
| `allowlist.WebsiteEntries` | service | The own addresses of one website. Its own endpoints of the integration API ask | `allowlist` |
| `allowlist.CountsConfigEntries` | factory | How many own addresses the config has. `schild status` asks, before any `Build` | `allowlist` |
| `released_clients.EditsReleasedClients` | service | Whom the operator let in again. The dashboard changes them, `waf`, `behaviour` and the agent API read | `released_clients` |
| `accesslock.AccessLocks` | service | The access locks and maintenance modes. Its own endpoints and commands ask | `accesslock` |
| `blocked_addresses.BlockedAddresses` | service | The blocks for one website. Its own endpoints of the integration API ask | `blocked_addresses` |
| `servercheck.Servers` | service | The summary of the servers. The overview of the dashboard asks | `servercheck` |
| `servercheck.CheckedHosts` | service | The servers with their reports and agents. Its own endpoints of the dashboard ask | `servercheck` |
| `agentapi.AgentAPI` | service | The switch of the agent API. The dashboard asks | `agentapi` |
| `dashboard.Pages` | service | Answers of the dashboard that the agent API and the integration API give too | `dashboard` |
| `dashboard.ReadsListener` | factory | Where the dashboard listens. `schild status` asks, before any `Build` | `dashboard` |

## 5. Hot-path discipline

- **Zero allocation where it counts.** One `requestState` per request,
  reused structs, and compiled lookup tables (one byte per crawler bot id, the
  WAF instance pointer) read through `atomic.Pointer`. A policy or rule change
  is a compile-once, swap-once operation in the background, not a per-request
  compile.
- **No `time.Sleep`.** Timeouts come from `context.Context` and `EvalLimits`
  (slot wait, budget, cancellation); periodic work uses tickers in background
  loops, never a sleep on the request path.
- **No `fmt.Print*`.** Structured `log/slog` loggers are passed in at
  construction time.
- **Never make the request wait on storage.** SQLite writes, incidents,
  events and audit entries are handed to background writers with non-blocking
  sends; a failed evaluation is answered 503, never passed uninspected.
- **Fail closed on the request path, fail open never on a timeout.**

## 6. What the tests enforce

`go test .` in `gateway/` runs the root test files against the source tree;
`mise run //gateway:test` runs them together with the rest of the module.

[arch_test.go](arch_test.go) parses every non-test Go file under
`internal/` and enforces:

- **Import boundaries** (`TestArchitectureImportBoundaries`): a feature never imports
  `internal/core` itself, and of another feature the contract only; a hot-path package never
  imports `store` or a management API; a management API imports of a feature the contract only
  (`legacyManagementFeatureImports` is empty and stays empty).
- **No rule without its package** (`TestNamedPackagesExist`): the rules name
  their packages one by one, each has to exist, and every folder of `feature/`
  is in a list. `notYetModules` has the one that keeps no rule yet, `waf_crowdsec`.
- **Modules can be left out** (`TestModuleImports`): only
  `caddyplugin/standard` imports a module, a module imports of other features
  the contracts only and not `internal/core` itself, and only its package `caddymodule` imports Caddy.
  `moduleImportsForNow` lists the exceptions and what ends each.
- **The hot path imports contracts only** (`TestHotPathImportsContractsOnly`): of every other
  feature the top package, and nothing below it. The contract of the hot path itself names only
  the two features whose type stands in `RequestFacts`, `geo` and `allowlist`.
- **`CalledFromHotPath` is the only way** (`TestCalledFromHotPathIsTheOnlyWay`): the interface lies
  in `called_from_hot_path.go` in the top package of a feature. No rule about imports keeps the code behind it from the database, because it lies
  in `internal`: that is for the review.
- **No stage is missing by accident**: `caddyplugin/standard` tests that the connected hot path
  has every module it asks, and `caddyplugin/without_crawlers` that a build without one
  module passes that stage alone.
- **The group and the monitoring name no guest** (`TestClusterNamesNoFeature`,
  `TestMonitoringNamesNoServerCheck`): who shares or answers something says it in its own file.
- **No `init()`** in `internal/core`, the features or `core/modules`
  (`TestNoInitInFeaturesOrApp`).
- **No `fmt.Print*`** in `core/modules` or a feature
  (`TestNoFmtPrintInFeaturesOrGate`).
- **No `time.Sleep`** in `core/modules` or a feature
  (`TestNoTimeSleepOnHotPath`).

[feature_shape_test.go](feature_shape_test.go) reads the rules of
[CODING_GUIDELINES.md](CODING_GUIDELINES.md), section 8, from the source:

- **Every feature has the same shape** (`TestFeatureShape`): its folders, its names, one package
  comment, and nothing exported that nobody else uses. A file `internal/for_<host>.go` is there exactly
  when a guard names an interface of that host, and `for_` is never the name of a folder.
  `called_from_hot_path.go` is there exactly when the hot path asks the feature.
- **The core imports no feature** (`TestCoreImportsNoFeature`), without an exception. The rule
  is about the code: the tests of `internal/core/test` run a whole gateway with its features. They are
  about the core all the same. A test of a feature in a whole gateway lies in the folder
  `test` of the feature.
- **The core holds only its own contracts** (`TestCoreHoldsOnlyItsOwnContracts`): an interface that
  only one feature can fulfil does not lie in `core/modules`.
- **Modules are looked up only in `Connect`** (`TestModulesAreLookedUpOnlyAtTheStart`), so no
  request and no call searches for one.
- **State that outlives a reload lies in a `StatePool`** (`TestStateLiesInAStatePool`), guards are
  last in their file (`TestInterfaceGuardsAreLast`), and no package is named after a pattern
  (`TestNoPackageNamedAfterAPattern`).
- **The website has a line for every package** (`TestPackageNotesAreComplete`).

[public_surface_test.go](public_surface_test.go) keeps a module of a third party possible (RFC-0153):

- **The public packages are a fixed list** (`TestPublicPackagesAreAFixedList`): what lies below
  `core/` or `feature/` and in no `internal`. `publicPackagesStillOpen` has those that nobody has
  decided on. The comment of each public contract says that its API is unstable
  (`TestPublicContractsSayHowStableTheyAre`).
- **Our features use only what a third party could** (`TestFeaturesUseOnlyWhatAThirdPartyCould`),
  but for what the lists there name.
- **They show no internal type** (`TestPublicPackagesShowNoInternalType` in
  [public_exposure_test.go](public_exposure_test.go)): a third party could not name it.
  `internalTypesInPublicPackages` has those that still do.
- **It works from outside** ([caddyplugin/from_outside](caddyplugin/from_outside/single_modules_test.go)):
  a Go module outside of this repository builds the core with one module at a time, and each build
  starts. It also builds and runs [examples/slow_requests](examples/slow_requests/README.md), the
  example of a module that somebody else wrote.
- **Test packages are for tests** (`TestTestPackagesAreForTests` in `arch_test.go`), and the code of a
  feature lies in `internal` (`TestCodeOfAFeatureIsInternal` in `feature_shape_test.go`).

[module_interfaces_test.go](module_interfaces_test.go) compares the overview of section 4 with the
guards in the code (`TestOverviewOfModuleInterfaces`).

[quality_test.go](quality_test.go) computes a scorecard (largest files,
cyclomatic complexity, internal fan-out) and ratchets it:

- **`TestCodeQualityRatchet`** — strict limits for `core/modules`
  (complexity ≤ 15, function length ≤ 80 lines) and global budgets locked at
  `0 / 0 / 0`: 0 files over 700 lines, 0 functions over 150 lines and 0
  functions with cyclomatic complexity above 25. Never raise them.
- **`TestCodeQualityReport`** prints the scorecard for reviewers
  (`go test -v -run TestCodeQualityReport .`).

## 7. Developer feedback loops

```sh
mise tasks --all              # every task, with a one-line description
mise run //gateway:test:unit  # fast unit tests: go test -short on all internal/..., without whole gateways (< 15 s)
mise run //gateway:test       # vet (dev and release tags) + the full suite, tests of whole gateways split across processes
mise run test                 # contracts + every Go module + component tests (short mode)
```

`test:unit` skips the folders `test` of the core and the features on purpose: those tests start real
gateways and measure time windows, so `test` runs them as several
processes (see [mise/lib/go-test.sh](mise/lib/go-test.sh)). Use `test:unit` while editing, `test` before a commit.

## 8. Where to look first

| Topic | File |
| --- | --- |
| Rules for contributors | [CODING_GUIDELINES.md](CODING_GUIDELINES.md) |
| Request pipeline | [feature/hot_path/internal/request_path/gate.go](feature/hot_path/internal/request_path/gate.go) |
| The gate and its features in one config | [feature/hot_path/internal/hot_path_service.go](feature/hot_path/internal/hot_path_service.go) |
| What a feature can do with a request | [feature/hot_path/answer.go](feature/hot_path/answer.go), [inspection.go](feature/hot_path/inspection.go), [finished_request.go](feature/hot_path/finished_request.go) |
| What becomes of a finished request | [feature/monitoring/internal/for_hot_path.go](feature/monitoring/internal/for_hot_path.go), [feature/events/impl/for_hot_path.go](feature/events/impl/for_hot_path.go) |
| How many requests and bodies at once | [feature/hot_path/internal/admission/admission.go](feature/hot_path/internal/admission/admission.go) |
| What the rules do with a request | [feature/waf/impl/request_inspection/inspector.go](feature/waf/impl/request_inspection/inspector.go) |
| What the gate asks its modules | [feature/hot_path/internal/request_path/model.go](feature/hot_path/internal/request_path/model.go) (`Modules`) |
| The core | [internal/core/doc.go](internal/core/doc.go) |
| The steps of a module | [core/modules/module.go](core/modules/module.go), [slots.go](core/modules/slots.go), [find.go](core/modules/find.go) |
| What the core asks a module | [core/modules/doc.go](core/modules/doc.go) |
| Caddy handler and directive | [feature/hot_path/caddymodule/handler.go](feature/hot_path/caddymodule/handler.go) |
| Config of Caddy for one application | [internal/core/caddymodule/caddymod.go](internal/core/caddymodule/caddymod.go) |
| Caddyfile of the operator | [internal/core/caddy_config/doc.go](internal/core/caddy_config/doc.go) |
| WAF engine and rule sets | [feature/waf/impl/engine/instance.go](feature/waf/impl/engine/instance.go) |
| One feature, start to finish | [feature/export/doc.go](feature/export/doc.go) |
| Boundaries and ratchets | [arch_test.go](arch_test.go), [feature_shape_test.go](feature_shape_test.go), [module_interfaces_test.go](module_interfaces_test.go), [quality_test.go](quality_test.go) |

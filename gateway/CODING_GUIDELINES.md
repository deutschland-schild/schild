# Gateway Coding Guidelines

Practical rules for keeping `gateway/` readable, predictable, and maintainable for both human developers and AI agents. The structural rules in sections 1 to 3, except the one on names, are enforced automatically by [arch_test.go](arch_test.go), parts of sections 6 to 9 by [feature_shape_test.go](feature_shape_test.go), and what others can import by [public_surface_test.go](public_surface_test.go), during `go test ./...` / `mise run //gateway:test`.

## 1. Package boundaries

- **Hot path vs. management:** Keep what runs with a request (`feature/hot_path`, and `CalledFromHotPath` of the features) strictly separate from management APIs (`feature/dashboard`, `feature/agent_api`, `feature/integration_api`).
- **No cross-feature imports:** `feature/<A>` must never import the code of `feature/<B>` or `internal/core`. The contract of another feature is fine: `export` imports `feature/monitoring` for the requests, never `monitoring/internal`. So a build can leave a feature out.
- **Every feature has the same folders:** `feature/<name>` is what others may import (or only a package comment), `internal/` holds the code, `caddymodule/` registers it with Caddy. There is no exception for a small feature. Go refuses an import of `internal` from outside the feature, in a test as well. `preflight` is a contract only (`contractsOnly` in [arch_test.go](arch_test.go)): the program `schild` asks for it, in `cmd/schild/internal/preflight`.
- **Public is only what another module uses or offers.** Anybody can import what lies outside `internal`, and what is public is hard to take back. A type or an error that only the feature itself uses lies in its `internal`, also when it is what the service and its own endpoints agree on. Public without a user of ours stay: the value that stands for a missing module (`NoServers`), an interface that another module implements or finds, an error or a constant that a caller of such an interface compares, and what Caddy needs.
- **What anybody can import is a fixed list:** every package below `core/` and `feature/` that lies in no folder `internal` is on a list in [public_surface_test.go](public_surface_test.go). A new one goes into `internal`, or the maintainer decides that it is public.
- **Package names with several words use underscores** (`portal_api_keys`, `waf_crowdsec`), and the folder has the same name. This differs from the Go convention on purpose: long names stay readable. Existing names stay as they are.
- **No SQLite or management imports on the hot path:** Hot-path stages read compiled in-memory state (`atomic.Pointer`) only — never synchronous SQLite queries or management packages.
- **The core is mechanism only:** `internal/core` imports no feature, and asks a module only what any module could answer (section 8, "What to check", point 3).

## 2. Explicit wiring & lifecycle (Caddy-inspired, without `init()` magic)

- **No `init()` in `internal/core` or `feature/*`:** Only the packages `caddymodule` have one, to register with Caddy. A module finds the others in `Connect`, so every dependency is traceable with "Go to Definition".
- **A module runs its own background work:** It holds its loops in a `background_loops.BackgroundLoops` of its own, begins them in `Start` and ends them in `Stop`. It opens and closes its listener with `own_listener.Listen` and `own_listener.StopServer`. No goroutine without one of them.
- **The core has one loop:** It reports suppressed log lines, and `Gateway.Loops` ([gateway.go](internal/core/gateway.go)) starts it. Every other loop belongs to a module, which starts it in `Start` and ends it in `Stop`.
- **Build new → validate → swap → cleanup:** Runtime config changes build an immutable new instance, validate it, swap it atomically, and clean up the old one. Long-lived counters and learning state live outside the reloadable snapshot.
- **Return endpoints, don't import management servers:** A feature that offers management endpoints returns `[]Endpoint` from `DashboardEndpoints()`, `IntegrationEndpoints()` or `AgentEndpoints()`. The list is made in `internal/for_<host>.go`, such as `for_dashboard_api.go`.

## 3. Hot-path discipline

- **No `time.Sleep` on the hot path:** Use `context.Context` timeouts, bounded semaphores (`EvalLimits`), or tickers in background loops.
- **No `fmt.Print*` in production packages:** Use structured `log/slog` loggers passed explicitly at construction time.
- **Keep hot-path allocations minimal:** Reuse per-request structs (`requestState`) and precompiled lookup tables (`atomic.Pointer`).

## 4. Keep files & PRs small and human-reviewable

- **One responsibility per file:** Do not append unrelated helpers to `gateway.go`.
- **Contracts first:** Any change to config, OpenAPI, or wire payloads starts in `contracts/` and passes `mise run //contract:test:vectors`.
- **Tests live next to the code:** Every new module ships with focused unit tests in the same package.
- **Changing a test keeps what it checks:** Compare the assertions before and after. When the behaviour changes on purpose, say so in the commit message.
- **Commits a person can review:** One commit for each functional change; notation, renames, moves and pure documentation get their own. Every commit builds.

## 5. Comments

We follow [antirez on code comments](https://antirez.com/news/124). Three kinds are what we aim for:

- **Design comments**, at the top of a package or file: how it works, why this way, and which simpler or obvious way does not work.
- **Why comments**, at the line or method: what a reader cannot see from the code, such as what goes wrong without it, what a caller can rely on, or what outlives a reload.
- **Guide comments**, inside longer functions: one short line for each section, so that a reader finds the place without reading everything.

What we leave out:

- **What the folders already say:** where the code lies, or what is missing.
- **Trivial comments:** Reading it takes as long as reading the code. `// Entries returns the entries.` goes. A method whose name says everything needs no comment.
- **"X implements Y":** The compiler checks that. Say briefly why the method exists.
- **Old code in comments:** Git has it.
- **Layers above:** A comment does not say who calls the method. It says what the method means and what a caller has to keep to. The layers below may be named, and so may the contracts the code uses.
- **Comments that assume the reader knows Caddy:** Say what Caddy does at that point.

**A feature has one package comment**, in the `doc.go` at its top. `internal` has no `doc.go`: two texts about one feature say the same twice. The parts always come in this order:

1. **Problem:** the first sentence says what the feature does. Then: which problem it solves, and what a user of it gets, with an example where a word is not clear.
2. **API:** what the feature offers, and to whom: endpoints, commands, the interface other modules ask. Say who calls whom while the gateway runs. It begins with the sentence that says how stable the API is, the same in every public contract, `config` and `core/*` included: "The API of this package is unstable: it can change in any release (RFC-0153)." `TestPublicContractsSayHowStableTheyAre` looks for it.
3. **Implementation idea:** how it works inside, in a few sentences or a small picture in ASCII when data passes through several steps.
4. **Implementation details:** only what is not obvious from the code, such as what happens when a step fails. Leave the part out when there is nothing.

The headings are those of `go doc`, and lists and pictures are indented, or `go doc` joins them into one line:

```go
// Package dynamic_routes serves websites that are added while the gateway runs, in
// addition to those of the Caddyfile.
//
// # Problem
//
// A portal adds a website for a customer, and nobody wants to edit the Caddyfile and
// reload for it. A route, such as shop.example to http://127.0.0.1:8080, is in force at
// once and still there after a restart. In a group it holds for every gateway.
//
// # API
//
// The module registers its endpoints with the dashboard API, which knows nothing of routes:
//
//	PUT /api/v0/routes/shop
//	  -> dashboard API     checks login, origin and CSRF token, writes the audit log
//	  -> putRoute          reads the JSON, answers with a status
//	  -> Put               checks, loads and stores the route
//
// # Implementation idea
//
// ...
package dynamic_routes
```

A doc comment stays when it adds a fact: `nil without one`, the unit, or the API operation a type is the answer of. Something temporary says `TEMPORARY` and what ends it.

```go
// Bad
// Cleanup implements caddy.CleanerUpper.

// Good
// Cleanup runs when the config ends or was refused. The last config that gives
// the lock back ends it.
```

## 6. Names

- **Name the thing, not its technical role:** A type is named after what it is in the domain. `Service`, `Manager`, `Entry`, `Data`, `Info`, `Answer` or `Verdict` alone say nothing. Existing ones change step by step.
- **Explicit names, more than Go code usually has:** `internal.NewExportService`, not `internal.New`; `ExportService`, built by the `ExportServiceFactory`, not `Exporter`. A name says what the thing is where it is used, without a look at the package or the declaration. Where the package says it already, the function does not repeat it: `export_record.NewFromEvent`.
- **Look at other projects first:** Before you propose a name, look up what established open source projects call the same thing, in Go above all, and say which. A name readers know from there needs no explanation.
- **What looks after many things is not named like one of them:** `accesslock.AccessLock` reads like a single lock, but the type stores, lifts and enforces all of them.
- **One word, one meaning:** Before you use a word, look at what it means elsewhere in the code. The German [glossary](../docs/brand/01-marke.md#glossar) names the terms users see.
- **`...State` is what survives a reload of Caddy,** as a whole or a part of it: `AccessLockState` lies in the `StatePool` of its module, with the name of the module in front. `Persistent...State` also survives a restart: it is the value in `schild.db`, with a copy in memory. Nothing that ends with its config is called so, in an API neither.
- **Different things get different types,** even when both are the result of a check. Similar names are no reason to merge them.
- **The Caddy module of a feature is `<Name>ServiceFactory`:** `caddy.RegisterModule(new(ExportServiceFactory))`, not `new(Module)`. It says what the type does, it builds the service. That it is a Caddy module says its package, `caddymodule`. The receiver is short: `m`.
- **A folder or type is not called after a pattern:** `export_record`, not `dto`.
- **An interface says what the module does for the one who asks:** `Provides<Thing>` with the method `<Thing>()` when it hands something over, such as `ProvidesSharedValues` with `SharedValues()`. `<Verb>s<Thing>` with the method `<Verb><Thing>` when it is called at a moment, such as `ChangesCaddyConfig` with `ChangeCaddyConfig`. The service reads like a list of sentences then. No `Has...` for something it hands over.
- **What others look for has no prefix:** the API of a module is named after the thing, `storage.Storage`, `cluster.Cluster`, `bots.Bots`. A large contract about something that is shared is named after that, `cluster.SharedBlocks`, not after the sharing.
- **Files are named after the type in them:** `export_service.go`, `export_service_test.go`. A file in `core/modules` is named after its subject, such as `site_blocks.go`. What a module does for another one lies in `internal/for_<host>.go` (section 8).

## 7. Shape of the code

- **Order in a file:** the main data structure, the secondary ones, the factory (`NewExportService`), then the methods. Interface guards, `var _ modules.SchildService = (*ExportService)(nil)`, are always the last lines, for every interface a type is made for. The value for a missing module has one too, `var _ AuditLog = noAuditLog{}`: whoever reads the type sees at once what it stands for. An interface that contains another one is enough, and an interface a type fulfils by chance has none. The guards of a service and of its factory are the one list of what the module can do.
- **A helper is a method of the type it works on:** `ing.Validate()`, not `ValidateIngress(ing)`, also where it is not exported. So it is found there. Four things stay functions: a constructor, a function that takes a struct of options, a helper on an interface (it stands right below the interface), and a comparison of two values of the same rank, such as `CheckUpstreamReload(running, next)`. What several packages need word for word becomes one function in `internal/lib`.
- **Fields in groups:** `// dependencies` is what the factory gets, `// instantiated` what it makes, `// state` what changes afterwards.
- **One file until it hurts:** A type and the functions that build it stay in one file. Another file needs a second main type, not only a second task.
- **Several implementations of one interface get a package:** `internal/sink` holds the interface `ExportSink` and one file for each kind, `nats_sink.go` and `otlp_sink.go`.
- **A part of `internal` gets its own package when it can stand alone:** it does not know the rest, and the rest needs only a few of its functions. `geo/internal/database_record` says what an entry of a database means, and knows nothing of files or downloads. Size alone is no reason: a part that would need its neighbours on both sides stays where it is.
- **What two packages share belongs to neither:** A type that both sides use gets a package below them. `internal` and `sink` both import `export_record`, and it imports neither, so there is no circle.
- **Private by default:** A type, function, method, field or constant is exported only when another package needs it, or an encoder such as JSON.
- **Deep modules** (Ousterhout, *A Philosophy of Software Design*): a small interface with a lot behind it. A module makes sense on its own, and calls rarely cross its boundary.
- **Shorter argument lists are a good sign.** A refactoring that adds arguments, or worse a boolean, probably cuts at the wrong place.
- **Two variants are one `if` at the top,** each branch readable from start to end, not many small conditions along the way.
- **Caddy's own mechanism first:** Before you write your own registry, list of instances, flag parsing or lifecycle, look at how Caddy and its modules do it.
- **State lives as long as one config.** What has to survive a reload is small, lies in a `StatePool` and is called `...State` (section 9).
- **A value with a meaning of its own is a value object:** also when all it does is keep two strings, two numbers or two periods apart. The model is `rules.State` in `contract/rules/state.go`: a struct with a private field, so that nobody makes a value past `Parse...`, with `String`, `IsZero` for "not set", `MarshalText` and `UnmarshalText`. What the callers ask about it is a method: `source.IsManual()`.
- **Convert only at the outer boundary:** Text becomes a value object where it comes in (JSON, database, URL, Caddyfile, command line) and text again where it goes out. The value object converts itself: `MarshalText` and `UnmarshalText` for JSON, also as the key of a map, `Value` and `Scan` for a column of the database. So the field of the JSON struct and the variable of `rows.Scan` have the type itself. In between nobody calls `Parse...` or `String()`, and no function takes the text.
- **Types instead of `any`:** Modules find each other through Go interfaces, not through names of commands.
- **Look up other modules once, in `Connect`:** A service that needs another module implements `modules.ConnectsToOthers`. The core calls `Connect(builtModules modules.BuiltModules) error` once, after every module was built and before any loads what it has stored. It looks with `builtModules.FindRequired`, `builtModules.FindOrAbsent` or `builtModules.FindAll` and keeps the result in a field; an error refuses the config. No lookup in a request, a call or a loop.
- **`Connect` only wires:** It asks another module for nothing but a part that its `Build` has made, such as `Group()` of `cluster`. The other one may not be connected yet and has not loaded what it has stored. So the order of the modules never counts.
- **Ask `cluster` who this gateway is:** `cluster.Cluster` is found in `Connect`, and its `Identity()` is there from then on: whether the gateway is in a group, the key for hashes that the gateways compare, and the name in its events. `Build` does not know it yet.
- **Read what is stored in `Load`:** A service with stored state finds the storage in `Connect`, `builtModules.FindRequired[storage.Storage]()`, keeps its `Database()` in a field and implements `modules.LoadsStoredState`. The core calls `Load(ctx) error` once, after `Connect` of every module and before `Start` of any. An error refuses the config. Another module found in `Connect` may be called there. The services load in the order of `StartSlot`, so only one of an earlier slot has loaded already.
- **Say whether you can work without the other module:** `builtModules.FindRequired[storage.Storage]()` refuses a build that lacks it, and the error names what is missing. `builtModules.FindOrAbsent(cluster.Alone)` goes on without it. Two modules for the same task are an error in both.
- **Who defines an interface defines the value for "not there":** `geo.NoGeo` lies next to `geo.Geo`. It is a real value that does nothing, so the caller calls it without a check for `nil`. The name is `No<Thing>`, or a word that says it better, such as `cluster.Alone`.
- **Name a slot for the start and one for the stop:** `StartSlot()` and `StopSlot()` of a service say when it starts and stops among the others. The entries stand in their order in [slots.go](core/modules/slots.go), and the core orders the modules by nothing else. Most services take `StartSlotFeatures` and `StopSlotFeatures`. A service that takes events or requests takes `StartSlotListeners` and `StopSlotListeners`, so that it sees the last one. The modules of one slot have no order among them. When an order between two of them matters, add an entry to the enum. It may carry the name of a module, such as `StopSlotMonitoring`.
- **Call another module directly:** `m.allowlist.Lookup(ip, "", now)`. No method of your own that only looks up another module, or passes the call on.
- **Delete unused code.**

## 8. A feature from top to bottom

`export` is the model. Look at it before you build a feature or bring an older one into this shape. [feature_shape_test.go](feature_shape_test.go) checks what a test can read from the source; `go test -run TestFeatureShape -v .` lists what a feature still lacks. A feature that has the shape leaves the list `notYetInShape` there.

```
feature/export/
  doc.go                     problem, API, implementation idea, details (section 5)
  caddymodule/
    module.go                ExportServiceFactory: Caddy makes it, Build calls internal.NewExportService
  config/
    export_config.go         ExportConfig: the settings, SetDefaults and Check
  internal/
    export_service.go        ExportService: Connect, Start, Stop, and the guards
    for_events.go            what it does with each event
    for_monitoring.go        what it does with each request
    export_record/           the type both sides below share, and how it is built
    sink/                    ExportSink and its implementations
```

A feature that others ask, or that the hot path asks, has more parts:

```
feature/blocked_addresses/
  called_from_hot_path.go    CalledFromHotPath: what runs with every request, and NoBlockedAddresses
  internal/
    blocked_address.go       BlockedAddress: what is blocked for a website
    called_from_hot_path.go  the code behind it
    for_integration_api.go   the endpoints it adds to the integration API
    for_cluster.go           what it shares with the group
```

- **The top level is the API of the feature:** interfaces and types others may use. `internal` fulfils them and is private: only `caddymodule`, the tests of the feature and its test package import it.
- **`<name>test/` is what the tests of others need of a feature,** such as `geo/geotest` (`audittest` for `audit_log`): only what they use, an alias for a type and a short function for a function. The names say what they are without the package they come from: `hot_pathtest.NewGate`, not `New`. A test that can use the contract does that. Only tests, `internal/apptest`, `internal/tools` and other such packages import it (`TestTestPackagesAreForTests`). A file has the build tag `!release`, unless a file without the tag needs its names: `go vet -tags release` checks those too, so the others lie in `not_in_release.go`. What makes an import cycle for tests lies in a package below, as `waf/waftest/enginetest`.
- **`internal/for_<host>.go` is what a feature does for another module, the host:** `for_dashboard_api.go`, `for_integration_api.go`, `for_agent_api.go`, `for_cluster.go`. The name says the direction. The host defines the interface, and the service fulfils it in this file. The file holds the method of the interface and what is there for it alone. It translates between the two: for an API it reads the request, calls the service and writes the answer. It decides nothing about the domain.
- **The file is there exactly when a guard names an interface of that host,** also when it holds one short method, as `export/internal/for_events.go`. So the folder shows with whom a feature has to do. What only the core asks, such as `Load` or `EndCalls`, stays in the file of the service, but for the config of Caddy.
- **`for_` is the name of a file only, never of a folder:** a large part that stands for itself becomes a package below `internal` that is named after what it holds, such as `accesslock/internal/served_routes`. It gets values and no service. The method of the interface stays in `internal/for_<host>.go` and calls it.
- **`CalledFromHotPath` is what a feature does with every request:** one interface, which has this name in every feature and lies in `called_from_hot_path.go` at the top level, with the value for "not there" next to it (`geo.NoGeo`). It is the list of the methods that run with requests, so none of them waits for the database or the network, and a review reads it for that. The service or its state fulfils it, and the code lies in `internal/called_from_hot_path.go`. A large part that needs values only is a package below `internal`, named after what it holds, such as `humancheck/internal/interstitial_page`. The hot path knows the feature by name and finds it in its `Connect`. That can come before the `Connect` of the feature, so a method asks for what the feature finds there with every request. The verbs are `Lookup` for a fact about the request, `Answer` for a feature that can answer it itself, and `Inspect` for its body. Where two features would have the same methods, the name also says what is answered (`AnswerCrawler`): `builtModules.FindOrAbsent` tells modules apart by their methods and refuses two that fit. The hot path imports nothing else of the feature (`TestHotPathImportsContractsOnly`), and the file is there exactly when it asks the feature. `feature/blocked_addresses` is the smallest example.
- **`internal/for_hot_path.go` is what a feature does with a finished request:** the service returns a `hot_path.FinishedStage`, and the hot path tells it what became of every request. The listeners have no order among them. They run after the answer and still inside the request, so whatever writes goes through a queue. A listener reads the `FinishedRequest` and never changes it. When the hot path itself has to ask such a feature something, the feature has a `CalledFromHotPath` too, with its value for "not there" next to it: `events` draws the number of an incident this way (`events.NoEvents`).
- **`internal/for_caddy_config.go` holds the rules of a feature for the config of Caddy:** what it sets in it, and what it refuses. The rules are functions, and the factory calls them in one line each, in `ChangeCaddyConfig` and `CheckCaddyConfig`, because no service exists while a config is checked. What a rule needs besides the JSON the core gives it with `modules.CaddyConfigFor`. A rule that refuses several things joins them with `errors.Join`: the report of the Caddyfile gets a line for each. It does not import Caddy: it works on the JSON.
- **`internal/<name>_tables` is what a feature adds to the module `storage`:** its tables, as a `table_definitions.TablesOfFeature`. That says how the tables are made, which rows end at some time, which are about a client and go when everything about an IP address is deleted, and which a group shares. It is data and no code. The storage opens the database and the transaction, and does these four things without knowing what the rows mean. The `init` of the package `caddymodule` hands it to `table_definitions.Register`, so a build has the tables of the modules it imports. It is a package of its own, so that a test can read the description without the rest of the code.
- **`internal/for_cluster.go` is what a feature shares with the other gateways of its group:** the values and tables (`cluster.SharedValue`, `cluster.SharedTable`), and what the module asks and tells itself on another gateway (`cluster.GroupExchange`). It says how the feature moves received data into its own structure. The group calls it and does not know what is in it.
- **`internal/for_preflight.go` is what a feature checks before a start:** its function `PreflightChecks` returns a `preflight.Checks`. No service exists then, so the factory hands them out (`preflight.ProvidesPreflightChecks`), and each check reads the settings of its module from the path of the config. `schild preflight` and `schild run` ask every module of the build.
- **`internal/for_monitoring.go` is what a feature tells the monitoring:** `server_check` reads the operating system of the server from its report, as a `monitoring.OperatingSystemSource`. The monitoring defines the interface and imports nothing of the feature.
- **`internal/for_jobs.go` is the work that is done once per period:** a list of `jobs.GroupJob`. In a group one gateway does it for all, and the feature does not know which.
- **What belongs to the feature itself has no `for_`:** `config`, `internal`, and parts such as `internal/sink`.
- **A part that a program outside the gateway links gets a package of its own next to `internal`,** such as `server_check/host_cli`. It imports neither Caddy nor the core, and of `internal` only packages of the same kind, such as `internal/host_check`. `cmd/schild-agent/main_test.go` names each package the agent may link.
- **A new interface gets a row in the overview** of [ARCHITECTURE.md](ARCHITECTURE.md#4-what-a-module-can-do-beyond-build): who has it and when it is called. The website shows the same tables. Look there first, the question may be answered already. `TestOverviewOfModuleInterfaces` fails without the row.
- **`feature_shape_test.go` checks it:** one package comment in the top `doc.go`, none in `internal` (`caddymodule` has its own), the files `for_<host>.go` against the guards, and `called_from_hot_path.go` against what the hot path asks.

A module returns its endpoints, and the API collects them from all modules when it opens its listener. So the API knows no single module, no module has to register or unregister anything, and a build without the API needs no special case:

```go
// internal/for_dashboard_api.go
func (s *DynamicRoutesService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/routes", Operation: "listRoutes", Handler: s.listRoutes},
	}
}
```

The life of a service:

1. Caddy makes an `ExportServiceFactory` for every config, a reload included, and fills in its settings from `apps.schild.modules.export`. `Provision` sets the defaults, `Validate` refuses wrong values.
2. `Build` makes the service from its settings and reads the files with secrets. It knows no other module, opens no connection and starts nothing: the config can still be refused. A stored value that it needs already it reads with `storage.OpenForReading`.
3. `Connect` looks up the other modules the service needs and keeps them in fields. `export` finds the counters, the events it observes, and its name in the group.
4. `Load` reads what the service has stored into memory. `export` stores nothing, so it has no `Load`.
5. `Start` connects to the servers it sends to and starts the background work, in the order of `StartSlot` among all modules.
6. `Stop` ends it within a fixed time, and sends or stores what is left, in the order of `StopSlot`.

The core takes each of the steps 2 to 5 with every module before it begins the next. An error in `Build`, `Connect` or `Load` refuses the whole config: a start ends with it, and at a reload the running config and its modules stay in force. A service of a refused config never comes to `Start` and `Stop`. What it has to open before `Start` it closes through `SchildCore.AtConfigEnd`.

**Every module of the build runs.** `apps.schild.modules` holds settings and nothing else: a module that is not in it runs with its defaults, as if `{}` stood there. So nobody switches a protection off by leaving a line out. A module that can be off has a setting of its own for it, such as `enabled` of `agent_api`. Who builds Caddy without a module gets a gateway without that feature. The core does not check for this case: it does not look into `schild.db` for what a missing module would have done.

**Settings:** `config/` holds them as a struct with JSON tags, and the factory embeds it. It is a package of its own because `caddymodule`, `internal` and `sink` all use it; it imports none of them. A Caddyfile sets them in the global option `schild`, by the names of the JSON tags, so a tag is a name an operator types. What the dashboard changes while the gateway runs is a type of its own, `...RuntimeConfig`, and lies in `schild.db`. A feature without settings, such as `crawlers`, has no `config/`.

What a reload must not lose goes into a `StatePool` (section 9).

**Tests of a feature in a whole gateway** lie in `test/` of the feature, as package `test`, and not in `internal/core/test`. They start one with `apptest.New`. What tests of several features need lies below `internal/apptest`: `group_of_gateways` starts a group, `reload_bench` a gateway whose Caddyfile the test writes, `api_clients` calls the three APIs. `internal/core/test` has the tests of the core itself, such as the slots, a reload and the end of a gateway.

A feature brings its own commands: `internal/command_<name>.go` holds `<Name>Command`, a `command_line.Command`, and the `init` of `caddymodule` registers it with `command_line.Register`. What a command does in the running gateway lies in `internal/host_commands.go` instead. `feature/allowlist` is an example. A feature can consist of commands only, such as `feature/setup_wizard` and `feature/status_command`: it has no service and stands in the list `commandsOnly` of the shape test. `cmd/schild` imports its `caddymodule`, because only the `schild` binary has these commands. A command about a part of the core or of the host, such as `schild ingress validate`, lies next to that part, below `internal/core` or `internal/host`, and `cmd/schild` lists it. A command that needs the running gateway declares a `host_commands.Operation` with its own private message types in `internal/host_commands.go`: the command calls it, the service answers it, and the core does not know the messages. `accesslock` is the model.

**Tables of a feature:** The queries lie with the feature that owns the rows, and run on `Querier(ctx)` of the store: that is the transaction of the context (`InTx`), or the database without one. Where only the feature reads the table, they are methods of a type in a package below `internal`, such as `dashboard/internal/stored_accounts`. `feature/events/stored_events` lies at the top level, because other features read events too. The table is described in the package `internal/<name>_tables` of the feature, which its `caddymodule` registers (`table_definitions.Register`). The tables of each feature have a version of their own: those of its first release are the `Baseline`, and every later change is one more entry in `Migrations`. Neither is ever edited after a release. The version of the file, in `storage/store/migrate.go`, counts for the tables of the storage alone. A build may lack the feature, so code outside it that reads its table asks `HasTable` first.

**Entries of the audit log:** A service that changes something on behalf of a person finds the log in `Connect`, `builtModules.FindOrAbsent(audit_log.NoAuditLog(database))`, and makes the change inside `Tx` or `Change`, so that change and entry are one transaction. In a build without `schild.audit_log` the change is made without an entry, still in one transaction, and nobody asks for nil. A command that changes `schild.db` itself, because the gateway may be stopped, opens it with `outbox.Open` of `feature/audit_log/outbox`.

What to check, in this order:

1. The folders and the files `internal/for_<host>.go`, as a move of its own that changes nothing else.
2. `<Name>ServiceFactory` builds a `<Name>Service` through `internal.New<Name>Service`. The factory passes single dependencies on, not the whole `SchildCore`, as long as they are few.
3. **The core imports no feature.** It asks only what any module could answer, through an interface of `core/modules` such as `ProvidesSiteBlocks` or `ProvidesOwnListener`, and it does not know who answers. What a feature needs in the config of Caddy it sets itself (`ChangesCaddyConfig`), and what it cannot allow there it refuses itself (`ChecksCaddyConfig`). What only one feature can do lies in that feature, with everything it needs: the core does not call it by name. `TestCoreImportsNoFeature` has no exceptions. A build that cannot work without a feature is refused by the app module `schild` in `caddyplugin`, not by the core. The hot path knows the features it asks by name, in the order of the checks, and calls each through its `CalledFromHotPath`. A field of `RequestFacts` or `FinishedRequest` that one feature fills begins with the name of that feature, such as `WAFScore` (`TestFieldsNameTheirFeature`).
   Features may ask each other. The interface lies at the top level of the one that offers it, such as `bots.Bots` or `geo.ProvidesDatabaseSource`, never in `core/modules` (`TestCoreHoldsOnlyItsOwnContracts`), and the others never import its `internal`.
4. Explicit names for types, fields, helpers and locals (section 6). `ctx`, `err`, `cfg`, `log` and one-letter receivers stay.
5. Order in the files, groups of fields, guards last, nothing exported without need (section 7).
6. Comments (section 5): the package comment of the feature first.
7. The tests move along with the same checks. A test in `package impl_test` gets a private name through `export_test.go`; do not export it for a test. Those of one part lie next to it, those of the whole way next to the service.
8. The places that name the folders: `arch_test.go`, `specs/features/`, `site/app/utils/packageNotes.ts`.

## 9. State that outlives a reload

A reload builds the services of the new config while those of the old one still run. Most of a module is made anew each time. A few things must not be lost, such as the count of wrong passwords: otherwise every reload would give an attacker new attempts. They lie in a [`state_pool.StatePool`](core/state_pool/state_pool.go). `feature/geo` is the model.

**Does it need to outlive a reload at all?** Only if a reload would lose something users notice or attackers can use, or if it is expensive to make again. `export` has no such state, so it has no pool. A value in `schild.db` is safe there; it needs a pool only for what is in memory with it.

**How a module does it**, all in `caddymodule/module.go`:

```go
var geoStates = state_pool.New[*internal.GeoState]()

type GeoServiceFactory struct {
	config.GeoConfig // the settings
}

func (m *GeoServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return internal.NewGeoService(m.GeoConfig, geoStates.Take(c, internal.NewGeoState), c.Log), nil
}
```

- `Take(c, create)` returns the state of this gateway. `create` runs for its first config only.
- `TakeOrLoad(c, load)` is for a state that can fail to be made, such as the open database of `storage`. After an error nothing stays behind. It is not for reading what is stored.
- What is stored gets into the state in `Load` of the service. At a reload the state from the pool has it already, and `Load` reads nothing again: a field `loaded` of the state says so.
- The state has a method `Destruct() error` that closes what it holds. Without it the code does not compile. If there is nothing to close, it is empty.

**What happens behind it:** The pool tells the core what to give back (`SchildCore.AtConfigEnd`). The core does it when the config has ended or was refused, also when another module refused it. If the gateway ends too, it stops first. `Destruct` runs when the last config has given the state back.

**What does not belong there:**

- Work and ports of a service. It starts them in `Start` and ends them in `Stop`.
- Settings. The new config has its own, and both configs use the state at the same time.
- A `Cleanup` method or a `caddy.UsagePool` of the module itself.

`TestStateLiesInAStatePool` in [feature_shape_test.go](feature_shape_test.go) checks that no module has a pool or a `Cleanup` of its own, and that a `StatePool` is a package variable in `caddymodule`. To test a module without Caddy, take [`test_config.New`](internal/apptest/test_config/test_config.go): two calls are the configs before and after a reload. `test_config.Load` takes a service through `Connect` and `Load`, and `test_config.Storage` is the storage for it.

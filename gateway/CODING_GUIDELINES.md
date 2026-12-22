# Gateway Coding Guidelines

Practical rules for keeping `gateway/` readable, predictable, and maintainable for both human developers and AI agents. The structural rules in sections 1 to 3, except the one on names, are enforced automatically by [arch_test.go](arch_test.go), and parts of sections 6 to 8 by [feature_shape_test.go](feature_shape_test.go), during `go test ./...` / `make gateway-test`.

## 1. Package boundaries

- **Hot path vs. management:** Keep request-path logic (`internal/core/gate`, `internal/core/caddymodule`, `internal/feature/*`) strictly separate from management APIs (`internal/feature/dashboard`, `internal/feature/agentapi`, `internal/feature/integrationapi`).
- **No cross-feature imports:** `internal/feature/<A>` must never import the code of `internal/feature/<B>` or `internal/app`. The contract of another feature is fine: `export` imports `feature/monitoring` for the requests, never `monitoring/impl`. So a build can leave a feature out.
- **Every feature has the same folders:** `feature/<name>` is what others may import (or only a package comment), `impl/` holds the code, `caddymodule/` registers it with Caddy. There is no exception for a small feature.
- **Package names with several words use underscores** (`portal_api_keys`, `waf_crowdsec`), and the folder has the same name. This differs from the Go convention on purpose: long names stay readable. Existing names stay as they are.
- **No SQLite or management imports on the hot path:** Hot-path stages read compiled in-memory state (`atomic.Pointer`) only — never synchronous SQLite queries or management packages.

## 2. Explicit wiring & lifecycle (Caddy-inspired, without `init()` magic)

- **No `init()` in `internal/app` or `internal/feature/*`:** Only the packages `caddymodule` have one, to register with Caddy. Wire components explicitly in `app.New` so every dependency is traceable with "Go to Definition".
- **Use `app` lifecycle interfaces:** New background loops implement `LoopRunner` (or `Starter`), runtime-reloaded components implement `Reloadable`, and resources with shutdown work implement `Cleaner`. Avoid adding ad-hoc goroutines or `Close()` calls directly to `app.go`.
- **Build new → validate → swap → cleanup:** Runtime config changes build an immutable new instance, validate it, swap it atomically, and clean up the old one. Long-lived counters and learning state live outside the reloadable snapshot.
- **Return routes, don't import management servers:** When exposing management endpoints from a feature, return `[]Route` (inspired by Caddy's `AdminRouter`) instead of importing `dashboard` or `agentapi`.

## 3. Hot-path discipline

- **No `time.Sleep` on the hot path:** Use `context.Context` timeouts, bounded semaphores (`EvalLimits`), or tickers in background loops.
- **No `fmt.Print*` in production packages:** Use structured `log/slog` loggers passed explicitly at construction time.
- **Keep hot-path allocations minimal:** Reuse per-request structs (`reqInfo`) and precompiled lookup tables (`atomic.Pointer`).

## 4. Keep files & PRs small and human-reviewable

- **One responsibility per file:** Do not append unrelated helpers to `app.go`.
- **Contracts first:** Any change to config, OpenAPI, or wire payloads starts in `contracts/` and passes `make contracts-test`.
- **Tests live next to the code:** Every new module or `Component` ships with focused unit tests in the same package.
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

A package comment says in one sentence what the feature does, then lists what a user of it looks for, with an example where a word is not clear. The lists are indented, or `go doc` joins them into one line:

```go
// Package export exports events into other systems:
//
//   - event logs (e.g. if a firewall rule was reconfigured)
//   - request logs
//
// Supported transports:
//
//   - OTLP (OpenTelemetry)
//   - NATS (plain and JetStream)
package export
```

How it works inside is the comment of `impl`: a small picture in ASCII when data passes through several steps, then one line for each step, with what happens when it fails.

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
- **Explicit names, more than Go code usually has:** `impl.NewExportService`, not `impl.New`; `ExportService`, built by the `ExportServiceFactory`, not `Exporter`. A name says what the thing is where it is used, without a look at the package or the declaration. Where the package says it already, the function does not repeat it: `export_record.NewFromEvent`.
- **Look at other projects first:** Before you propose a name, look up what established open source projects call the same thing, in Go above all, and say which. A name readers know from there needs no explanation.
- **What looks after many things is not named like one of them:** `accesslock.AccessLock` reads like a single lock, but the type stores, lifts and enforces all of them.
- **One word, one meaning:** Before you use a word, look at what it means elsewhere in the code. The German [glossary](../docs/brand/01-marke.md#glossar) names the terms users see.
- **`...State` is what survives a reload of Caddy,** as a whole or a part of it: `AccessLockState` lies in the `caddy.UsagePool` of its module, with the name of the module in front. `Persistent...State` also survives a restart: it is the value in `schild.db`, with a copy in memory. Nothing that ends with its config is called so, in an API neither.
- **Different things get different types,** even when both are the result of a check. Similar names are no reason to merge them.
- **The Caddy module of a feature is `<Name>ServiceFactory`:** `caddy.RegisterModule(new(ExportServiceFactory))`, not `new(Module)`. It says what the type does, it builds the service. That it is a Caddy module says its package, `caddymodule`. The receiver is short: `m`.
- **A folder or type is not called after a pattern:** `export_record`, not `dto`.
- **Files are named after the type in them:** `export_service.go`, `export_service_test.go`. A file in `internal/core/modules` is named after the package it is a contract for.

## 7. Shape of the code

- **Order in a file:** the main data structure, the secondary ones, the factory (`NewExportService`), then the methods. Interface guards, `var _ modules.SchildService = (*ExportService)(nil)`, are always the last lines, for every interface a type is made for.
- **Fields in groups:** `// dependencies` is what the factory gets, `// instantiated` what it makes, `// state` what changes afterwards.
- **One file until it hurts:** A type and the functions that build it stay in one file. Another file needs a second main type, not only a second task.
- **Several implementations of one interface get a package:** `impl/sink` holds the interface `ExportSink` and one file for each kind, `nats_sink.go` and `otlp_sink.go`.
- **What two packages share belongs to neither:** A type that both sides use gets a package below them. `impl` and `sink` both import `export_record`, and it imports neither, so there is no circle.
- **Private by default:** A type, function, method, field or constant is exported only when another package needs it, or an encoder such as JSON.
- **Deep modules** (Ousterhout, *A Philosophy of Software Design*): a small interface with a lot behind it. A module makes sense on its own, and calls rarely cross its boundary.
- **Shorter argument lists are a good sign.** A refactoring that adds arguments, or worse a boolean, probably cuts at the wrong place.
- **Two variants are one `if` at the top,** each branch readable from start to end, not many small conditions along the way.
- **Caddy's own mechanism first:** Before you write your own registry, list of instances, flag parsing or lifecycle, look at how Caddy and its modules do it.
- **State lives as long as one config.** What has to survive a reload is small, lies in a `caddy.UsagePool` and is called `...State`.
- **Types instead of `any`:** Modules find each other through Go interfaces, not through names of commands.
- **Delete unused code.**

## 8. A feature from top to bottom

`export` is the model. Look at it before you build a feature or bring an older one into this shape. [feature_shape_test.go](feature_shape_test.go) checks what a test can read from the source; `go test -run TestFeatureShape -v .` lists what a feature still lacks. A feature that has the shape leaves the list `notYetInShape` there.

```
feature/export/
  doc.go                     what it does, for a user of it; the contract, if others ask it something
  caddymodule/
    module.go                ExportServiceFactory: Caddy makes it, Build calls impl.NewExportService
  impl/
    doc.go                   how it works inside, with a picture
    export_service.go        ExportService: Start, Stop, and what it observes
    export_record/           the type both sides below share, and how it is built
    sink/                    ExportSink and its implementations
```

The life of a service:

1. Caddy makes an empty `ExportServiceFactory` for every config, a reload included.
2. `Build` reads the settings and refuses wrong ones with an error. It opens no connection and starts nothing: the config can still be refused.
3. `Start` connects and starts the background work.
4. `Stop` ends it within a fixed time, and sends or stores what is left.

State that has to survive a reload, such as `GeoState`, lies in a `caddy.UsagePool` in `caddymodule`. The old and the new config exist at the same time, and the new one finds the state with the same key. That key is always the store: it stays the same in a reload, and every gateway has its own. `feature/geo` is the model, a test checks the three steps:

1. `Build` takes the state: `geoStates.LoadOrStore(c.Store, impl.NewGeoState())`. `LoadOrNew` is for a state that costs something to make, or can fail.
2. `Build` remembers the key: `m.store = c.Store`.
3. `Cleanup` gives it back: `geoStates.Delete(m.store)`. The last config closes the state.

What to check, in this order:

1. The three folders, as a move of its own that changes nothing else.
2. `<Name>ServiceFactory` builds a `<Name>Service` through `impl.New<Name>Service`. The factory passes single dependencies on, not the whole `SchildCore`, as long as they are few.
3. A contract that belongs to one feature lies in `feature/<name>`, such as `monitoring.RequestObserver`. `internal/core/modules` keeps what the core itself asks.
4. Explicit names for types, fields, helpers and locals (section 6). `ctx`, `err`, `cfg`, `log` and one-letter receivers stay.
5. Order in the files, groups of fields, guards last, nothing exported without need (section 7).
6. Comments (section 5): the package comment of the feature and that of `impl` first.
7. The tests move along with the same checks. Those of one part lie next to it, those of the whole way next to the service.
8. The places that name the folders: `arch_test.go`, `specs/features/`, `site/app/utils/packageNotes.ts`.

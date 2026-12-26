# AGENTS.md — Gateway

Rules for contributors and coding agents working in `gateway/`. The root
[AGENTS.md](../AGENTS.md) and [DEVELOPMENT.md](../DEVELOPMENT.md) stay in
force: no push without a go, English identifiers, `git commit -s`, nothing
private in files. This file is the module map; the why is in
[ARCHITECTURE.md](ARCHITECTURE.md). Read
[CODING_GUIDELINES.md](CODING_GUIDELINES.md) before you write code: comments,
names and the shape of the code.

## 1. Ten-second mental model

The request path is one chain, top-down, and imports only point down:

| Layer | Package | You touch it when… |
| --- | --- | --- |
| Contracts between modules | `core/modules` | Defining what the core and the modules know of each other (`SchildCore`, `ConnectsToOthers`, `ProvidesSiteBlocks`, …). It is the list of what the core asks any module |
| Request gate | `feature/hot_path/internal/request_path` | Wiring the stages into `Gate.Serve` (start → guardStop → allowBypass → evaluate → decideRequest → handover) |
| Rest of the hot path | `feature/hot_path/internal/*` | `attribution` (client, proxies, website), `admission` (requests and bodies at once, waiting page), `recheck` (several checks of one request) |
| Core | `internal/core/*` | Changing how a gateway runs, whatever its modules do: the steps of a module, reloads, the config of Caddy. `caddy_config`, `caddymodule`, `gateway_of_config`, `host_commands`; the public part is `core/*` with `command_line`, `modules`, `state_pool`. It imports no feature |
| What decides about a request | `feature/*` | Adding or changing one protection: `accesslock`, `allowlist`, `behaviour`, `blocked_addresses`, `crawlers`, `humancheck`, `waf` (with `ruleset`), `waf_crowdsec` |
| What others are built on | `feature/*` | `storage` (`schild.db`, with `store`), `events`, `audit_log`, `metrics`, `jobs` |
| Knowledge and reports | `feature/*` | `bots`, `geo`, `monitoring` (with `reqring`), `servercheck`, `export`, `released_clients`, `dynamic_routes` |
| Commands only | `feature/*` | `preflight`, `setup_wizard`, `status_command`: they have no service |
| Management APIs | `feature/*` | Operator and agent APIs on their own listeners: `dashboard` (`/api/v0`), `agentapi` (`/agent/v0`), `integrationapi` |
| Libraries | `internal/lib/*` | Adding a helper that knows neither the gateway nor a feature: `background_loops`, `blockpage`, `body_temp`, `buildinfo`, `clientip`, `config_defaults`, `decide`, `listenaddr`, `own_listener`, `pagekit`, `passhash`, `pathtpl`, `php_form`, `problem`, `process_log`, `ratelog`, `redact`, `tlslisten`, `uaclass`, `useragent` |
| Host | `internal/host/*` | nftables, log check, `schild front`: what runs outside the gateway. The server check and its agent lie in `feature/servercheck` |
| Cluster | `feature/cluster` | The group of gateways: `internal/` what it shares, `internal/mesh/` peers and signed changes in the background |

One request: Caddy calls `http.handlers.schild` (`feature/hot_path/caddymodule`), which
has the one `request_path.Gate` from the module `schild.hot_path`. A build without it is refused. `Gate.Serve` runs the stages, each reading compiled state
from an `atomic.Pointer`; a rule swap is compile-once, swap-once in the
background. Management packages never wrap the hot path. The hot-path packages
(`hotPathPackages` in `arch_test.go`) never import `store` or a management package. The request path
never reads or writes SQLite: events and incidents reach `store` only through
non-blocking sends to the background writers of the module `schild.events`. What a feature does
with a request stands in its `CalledFromHotPath`, and none of these methods asks the database.

A module comes to work in four steps, each with every module before the next one begins: `Build`,
`Connect`, `Load`, `Start`. It finds the others in `Connect` only
(`builtModules.FindRequired`, `FindOrAbsent`, `FindAll`), and says what it can do with an
interface of [ARCHITECTURE.md, section 4](ARCHITECTURE.md#4-what-a-module-can-do-beyond-build).

## 2. Where new code goes

Decision table — pick the row before creating a file:

| Task | Home | Contract |
| --- | --- | --- |
| New protection | `feature/<name>` as a module | `CalledFromHotPath` in `called_from_hot_path.go` of the feature, its place in the order in `feature/hot_path/internal/request_path`; brings its own endpoints |
| New hot-path helper (attribution, limit, page) | `feature/hot_path/internal/<name>`; without state and of use to others too `internal/lib/<name>` | Add it to `hotPathPackages` in `arch_test.go`: never `store` or a management API |
| New management endpoint | the module it belongs to, `internal/for_dashboard_api.go`, `for_integration_api.go` or `for_agent_api.go`, as in `allowlist`; what belongs to an API itself, such as the login, in the `internal` of that API | OpenAPI contract first, then handler |
| New check of the server | `feature/servercheck/internal/host_check`; its command line in `host_cli`, its systemd units in `host_setup` | Read-only, `contract/host-check.md` |
| New check before a start | `internal/for_preflight.go` of the module it belongs to (`preflight.ProvidesPreflightChecks`); of the Caddyfile or the addresses `internal/core/caddy_config` | Writes nothing on the host; no secret in a line |
| Something new the group shares | `internal/for_cluster.go` of the module it belongs to (`cluster.ProvidesSharedValues`, `ProvidesSharedTables`, `ProvidesGroupExchanges`); a new class of records in `feature/cluster/internal` | `contract/cluster.md`, `Roster.Check` |
| New background loop | the service of the module it belongs to, in a `background_loops.BackgroundLoops` | `Start` begins it, `Stop` ends it and waits |
| New work once per period, in a group by one gateway | `internal/for_jobs.go` of the module it belongs to | `jobs.ProvidesGroupJobs` |
| New table | `internal/<name>_tables` of the feature that owns the rows | `table_definitions.TablesOfFeature`, and `table_definitions.Register` in `init` of the feature's `caddymodule` |
| Rules source or effect | `feature/waf/internal/registry` (+ `feature/waf_crowdsec` for crowdsec) | `contract/rules` |
| New module, or a contract between modules | `feature/<name>` in the shape of `export` ([CODING_GUIDELINES.md](CODING_GUIDELINES.md), section 8); its contract there too; in `core/modules` only what the core asks any module | `modules.SchildServiceFactory`; add it to `caddyplugin/standard` and to `modulePackages` in `arch_test.go`; a new interface gets a row in `ARCHITECTURE.md`, section 4 |
| What the core does with any module | `internal/core` | `modules.go` (the steps), `reload.go`, `run.go` (the end) |

Of another feature only the contract may be imported, its top package, and never its `internal` or
`internal/core` itself. `preflight` still has `impl` in place of `internal` (`stillNamedImpl` in
`feature_shape_test.go`). What the tests of others need of a feature lies in `feature/<name>/<name>test`. The core imports no feature. A hot-path package never imports `store` or a
management API. The rules name their packages one by one, and every folder of
`feature/` is in a list. The packages in `notYetModules` have no rule until they
become a module. Features expose endpoints by returning `[]Endpoint`, never
by importing the `internal` of `dashboard` or `agentapi`. If you need something from another
feature, put it into the contract of that feature. `core/modules` holds only what the core
asks any module.

## 3. Hot-path invariants

These are contracts, not style:

- **0 allocs/op** on the `monitoring` recorder's `record` — the common request
  (its path, ASN, referrer and rules already in the per-second top tables)
  must not allocate. The same holds for per-request structs and compiled
  lookup tables. Run
  `cd gateway && go test -run '^$' -bench Record ./feature/monitoring/internal`; the
  `testing.AllocsPerRun(...) != 0` assertions are the hard gate.
- **No `time.Sleep`** on the request path. Timeouts come from `context.Context`
  and `EvalLimits`; periodic work is tickers in loops.
- **No `fmt.Print*`** in `core/modules` or `feature/*`: log through an
  injected `log/slog` logger.
- **No `init()`** in `internal/core`, `core/modules` or `feature/*`. Only the packages
  `caddymodule` register with Caddy in `init()`.
- **Never block a request on storage**: events, incidents, audit entries and
  every SQLite write go to background writers through non-blocking sends (a
  full queue drops the record and counts it, never waits). Request-path code
  never runs a query or a write against `store`; the request path keeps its
  own state in memory. A failed evaluation is answered 503, never passed.
- **Fail closed on the request path**; never fail open on a timeout.
- **Build new → validate → swap → cleanup** for runtime changes; an in-flight
  request keeps the instance it started with.
- One `requestState` per HTTP request holds what the gate knows of it.
- Contract changes (config, OpenAPI, wire payloads) start in `contract/` and
  must pass `mise run //contract:test:vectors`.

## 4. Fast feedback loop

Run from the repository root unless noted:

```sh
mise run //gateway:test:unit                # fast loop: go test -short, without whole gateways (< 15 s)
cd gateway && go test .                     # module root guardrails: import boundaries, shape of a feature, overview of the interfaces, quality
cd gateway && go test -race ./...           # race detector when concurrency changes (needs cgo, CGO_ENABLED=1)
golangci-lint run ./...                     # v2 config at repo root: errcheck, errorlint, exhaustive, gocritic, gosec
cd gateway && go vet ./...                  # same as in mise run //gateway:test; also run with -tags release
mise run //gateway:test                     # vet (dev and release tags) + full suite (tests of whole gateways split across processes)
```

Use `mise run //gateway:test:unit` while editing and `mise run //gateway:test` before a commit:
the tests of `internal/core/test` and `feature/<name>/test` start real gateways and
measure time windows, so `//gateway:test` runs them in separate processes ([mise/lib/go-test.sh](mise/lib/go-test.sh)). `mise run //gateway:bench` runs the
overhead benchmarks (`feature/hot_path/internal/request_path`, `feature/waf/internal/engine`, `internal/core/caddymodule`).
In a sandbox with a read-only module cache, run Go with
`GOCACHE=/tmp/... CGO_ENABLED=0` and `go test -p 1`, and never touch
`/cache/go/mod`.

In a macOS sandbox for agents ([claude-safe](https://sandstorm.de/blog/posts/claude-safe),
a wrapper around Agent Safehouse) unix sockets, `*.key` files, `.git` and
localhost are blocked by default. Then the tests of the control socket, of the
cluster and of HTTPS reloads fail with `operation not permitted` on unchanged
code. Start the agent with:

```sh
claude-safe --enable=sockets,tmp-keys,git --allow-localhost
```

`sockets` and `tmp-keys` open a private `$TMPDIR` only. `--allow-localhost`
opens every local port, those of your other local services too. A range
(`--allow-localhost=20000-20050`, at most 1000 ports) is not enough yet:
servers under test take ports from 10000 to 30199
(`internal/apptest/testport`), and many test backends take any port the kernel
gives. Docker is not needed for the Go tests.

## 5. Quality ratchets

`quality_test.go` computes a scorecard for `internal/` and enforces it on
every `go test .`. Current hard limits:

| Limit | Budget |
| --- | --- |
| File size | 0 files over 700 LOC |
| Function length | 0 functions over 150 LOC |
| Cyclomatic complexity | 0 functions over CC 25 |
| `core/modules` strict | complexity ≤ 15, function length ≤ 80 |

Do not raise a budget. Refactor instead: split files by responsibility, extract
small helpers, move pure logic into a `_test.go`-friendly package. See the full
scorecard with `cd gateway && go test -v -run TestCodeQualityReport .`.

## 6. Adding a package

- One responsibility per package; put it in the layer from section 2.
- A feature has one package comment, in the `doc.go` at its top
  ([CODING_GUIDELINES.md](CODING_GUIDELINES.md), section 5). Another package says what it is in a
  `doc.go`, or in its main file when it is small. Never write a package comment in two files.
- What lies below `core/` or `feature/` and in no `internal` can be imported by anybody. It is on a
  list in `public_surface_test.go`, and the maintainer decides about a new one.
- Every package has a line in `site/app/utils/packageNotes.ts`
  (`TestPackageNotesAreComplete`).
- Ship focused tests next to the code. If the package introduces a boundary, add it to the rules
  of `arch_test.go`.
- The settings of a module are a struct in its `config/`, and lie in Caddy's JSON at
  `apps.schild.modules.<name>`. A setting of the gateway itself lies in `internal/core/gateway_settings`. Never read a
  config file on the request path.

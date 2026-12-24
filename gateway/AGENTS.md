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
| Contracts between modules | `internal/core/modules` | Defining what the core and the modules know of each other (`SchildCore`, `ConnectsToOthers`, `AddsSiteBlocks`, …) |
| Request gate | `internal/feature/hot_path/impl/request_path` | Wiring the stages into `Gate.Serve` (start → guardStop → allowBypass → evaluate → decideRequest → handover) |
| Rest of the hot path | `internal/feature/hot_path/impl/*` | `attribution` (client, proxies, website), `admission` (requests and bodies at once, waiting page), `recheck` (several checks of one request) |
| Core | `internal/core/*` | Changing what every feature needs: `caddy_config`, `caddymodule`, `command_line`, `gateway_of_config`, `host_commands`, `modules`, `state_pool` |
| Protections | `internal/feature/*` | Adding or changing one self-contained protection: `accesslock`, `allowlist`, `behaviour`, `blocked_addresses`, `crawlers`, `humancheck` |
| Other features | `internal/feature/*` | Changing one capability around them: `bots`, `export`, `geo`, `monitoring` (with `reqring`), `servercheck`, `waf` (with `ruleset`), `waf_crowdsec` |
| Management APIs | `internal/feature/*` | Operator and agent APIs on their own listeners: `dashboard` (`/api/v0`), `agentapi` (`/agent/v0`), `integrationapi` |
| Libraries | `internal/lib/*` | Adding a helper without state: `blockpage`, `body_temp`, `buildinfo`, `clientip`, `config_defaults`, `decide`, `pagekit`, `passhash`, `pathtpl`, `process_log`, `redact`, `useragent` |
| Host | `internal/host/*` | nftables, log check, `schild front`: what runs outside the gateway. The server check and its agent lie in `internal/feature/servercheck` |
| Cluster | `internal/feature/cluster` | The group of gateways: `impl/` what it shares, `impl/mesh/` peers and signed changes in the background |
| Wiring root | `internal/core` | Constructing components, swaps, loops, listeners |

One request: Caddy calls `http.handlers.schild` (`feature/hot_path/caddymodule`), which
has the one `request_path.Gate` from the module `schild.hot_path`. A build without it is refused. `Gate.Serve` runs the stages, each reading compiled state
from an `atomic.Pointer`; a rule swap is compile-once, swap-once in the
background. Management packages never wrap the hot path. The hot-path packages
(`hotPathPackages` in `arch_test.go`) never import `store` or a management package. The request path
never reads or writes SQLite: events and incidents reach `store` only through
non-blocking sends to the background writers of the module `schild.events`, and `feature/*` import `store` for record types
and injected callbacks, not for queries during a request.

## 2. Where new code goes

Decision table — pick the row before creating a file:

| Task | Home | Contract |
| --- | --- | --- |
| New protection | `internal/feature/<name>` as a module | `CalledFromHotPath` in `called_from_hot_path.go` of the feature, its place in the order in `internal/feature/hot_path/impl/request_path`; brings its own routes |
| New hot-path helper (attribution, limit, page) | `internal/feature/hot_path/impl/<name>`; without state and of use to others too `internal/lib/<name>` | Add it to `hotPathPackages` in `arch_test.go`: never `store` or a management API |
| New management endpoint | the module it belongs to (`for_dashboard_api/`, `for_integration_api/`, `for_agent_api/`, as in `accesslock`); for a feature that is no module yet `internal/feature/dashboard/impl` (or `agentapi`, `integrationapi/impl`) | OpenAPI contract first, then handler |
| New check of the server | `internal/feature/servercheck/host_check`; its command line in `host_cli`, its systemd units in `host_setup` | Read-only, `contract/host-check.md` |
| New check before a start | `for_preflight/` of the module it belongs to (`preflight.HasPreflightChecks`); of the Caddyfile or the addresses `internal/core/caddy_config` | Writes nothing on the host; no secret in a line |
| Something new the group shares | `for_cluster/` of the module it belongs to (`cluster.HasSharedValues`, `HasSharedTables`, `HasGroupExchanges`); a new class of records in `internal/feature/cluster/impl` | `contract/cluster.md`, `Roster.Check` |
| New background loop / reload | `internal/core` (`LoopRunner`, `Reloadable`, `Cleaner`) | `lifecycle.go`, `core.NewGateway` |
| Rules source or effect | `internal/feature/waf/impl/registry` (+ `internal/feature/waf_crowdsec` for crowdsec) | `contract/rules` |
| New module, or a contract between modules | `internal/feature/<name>` in the shape of `export` ([CODING_GUIDELINES.md](CODING_GUIDELINES.md), section 8); its contract there too; in `internal/core/modules` only what the core asks any module | `modules.SchildServiceFactory`; add it to `caddyplugin/standard` and to `modulePackages` in `arch_test.go` |
| Wire everything together | `internal/core` only | `core.NewGateway` |

Cross-feature imports are refused: a protection never imports another one or
`internal/core` itself; a hot-path package never imports `store` or a management API; a management
API never imports a protection (the frozen legacy exceptions live in
`arch_test.go`). The rules name their packages one by one, and every folder of
`feature/` is in a list. The packages in `notYetModules` have no rule until they
become a module. Features expose endpoints by returning `[]Endpoint`, never
by importing the `impl` of `dashboard` or `agentapi`. If you need something from another
layer, put it in `internal/core/modules` or a contract package.

## 3. Hot-path invariants

These are contracts, not style:

- **0 allocs/op** on the `monitoring` recorder's `record` — the common request
  (its path, ASN, referrer and rules already in the per-second top tables)
  must not allocate. The same holds for per-request structs and compiled
  lookup tables. Run
  `cd gateway && go test -run '^$' -bench Record ./internal/feature/monitoring/impl`; the
  `testing.AllocsPerRun(...) != 0` assertions are the hard gate.
- **No `time.Sleep`** on the request path. Timeouts come from `context.Context`
  and `EvalLimits`; periodic work is tickers in loops (`tick`, `every`).
- **No `fmt.Print*`** in `core/modules`, `gate`, `feature/*`: log through an
  injected `log/slog` logger.
- **No `init()`** in `app`, `feature/*`, `core/modules`. Wire explicitly in
  `core.NewGateway`. (Only the packages `caddymodule` register with Caddy in `init()`.)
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
  must pass `make contracts-test`.

## 4. Fast feedback loop

Run from the repository root unless noted:

```sh
make gateway-unit          # fast loop: go test -short on ./internal/... except internal/core (< 15 s)
cd gateway && go test .    # module root guardrails: arch_test.go + quality_test.go (import boundaries, no init/fmt/Sleep)
cd gateway && go test -race ./internal/...   # race detector when concurrency changes (needs cgo, CGO_ENABLED=1)
golangci-lint run ./...    # v2 config at repo root: errcheck, errorlint, exhaustive, gocritic, gosec
cd gateway && go vet ./... # same as in make gateway-test; also run with -tags release
make gateway-test          # vet (dev and release tags) + full suite (internal/core split across processes)
```

Use `make gateway-unit` while editing and `make gateway-test` before a commit:
`internal/core` starts real gateways and measures time windows, so `gateway-test`
runs it in separate processes (`APP_TEST_PROCS`). `make gateway-bench` runs the
overhead benchmarks (`internal/feature/hot_path/impl/request_path`, `internal/feature/waf/impl/engine`, `internal/core/caddymodule`).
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
| `internal/core/modules` strict | complexity ≤ 15, function length ≤ 80 |

Do not raise a budget. Refactor instead: split files by responsibility, extract
small helpers, move pure logic into a `_test.go`-friendly package. See the full
scorecard with `cd gateway && go test -v -run TestCodeQualityReport .`.

## 6. Adding a package

- One responsibility per package; put it in the layer from section 2.
- Start with a `doc.go` (`// Package <name> ...`) that says what it is and
  which layer it belongs to. Package comments in a primary file are accepted
  (Go picks the package clause of the lexical first file, so renaming that
  file can silently change what `go doc` shows); prefer `doc.go` for new code.
  Never duplicate a package comment in two files.
- Ship focused tests next to the code. A new module or `Component`
  needs focused unit tests; if it introduces a boundary, add it to
  `arch_test.go`'s rules and to the frozen legacy list only when it is
  pre-existing debt.
- If the package needs configuration, add the field to `contract/` first and a
  `Reloadable` implementation in `internal/core`; never read the file on the
  request path.

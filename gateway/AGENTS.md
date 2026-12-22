# AGENTS.md — Gateway

Rules for contributors and coding agents working in `gateway/`. The root
[AGENTS.md](../AGENTS.md) and [DEVELOPMENT.md](../DEVELOPMENT.md) stay in
force: no push without a go, English identifiers, `git commit -s`, nothing
private in files. This file is the module map; the why is in
[ARCHITECTURE.md](ARCHITECTURE.md).

## 1. Ten-second mental model

The request path is one chain, top-down, and imports only point down:

| Layer | Package | You touch it when… |
| --- | --- | --- |
| Verdict core | `internal/verdict` | Defining a request-path contract (`Stage`, `Observer`, `Chain`, `Request`, `Verdict`). No internal imports |
| Hot path | `internal/hotpath/*` (`caddymod`, `waf`, `decide`, `clientip`, `connlimit`, `geo`, `pagekit`, `blockpage`, `waitpage`, `failopen`) | Changing how one HTTP request is inspected, limited, decided or answered |
| Features | `internal/feature/*` (`accesslock`, `allowlist`, `behaviour`, `blockrules`, `crawlers`, `humancheck`) | Adding or changing one self-contained protection |
| Request path | `internal/gate` | Wiring the stages into `Gate.Serve` (start → guardStop → allowBypass → evaluate → decideRequest → handover) |
| Management | `internal/management/*` (`dashboard` `/api/v0`, `agentapi` `/agent/v0`, `integrationapi`) | Operator and agent APIs on their own listeners |
| Wiring root | `internal/app` | Constructing components, swaps, loops, listeners |
| Host / platform | `internal/host/*`, `internal/platform/*` | Host checks, agent, nftables, small shared utilities |
| Supporting libs | `store`, `cluster`, `auditlog`, `eventlog`, `ruleset`, `hub`, `jobs`, `monitoring`, `reqring`, `sites`, `bots`, `control`, `ingressfile`, `agent` | Everything off the request path |

One request: Caddy calls `http.handlers.schild` (`hotpath/caddymod`), bound to
the one `gate.Gate`. `Gate.Serve` runs the stages, each reading compiled state
from an `atomic.Pointer`; a rule swap is compile-once, swap-once in the
background. Management packages never wrap the hot path. `hotpath/*` and
`verdict` never import `store` or a management package. The request path
never reads or writes SQLite: events and incidents reach `store` only through
non-blocking sends to background writers (`gate.RunIncidents`, the
`eventlog` writer), and `gate`/`feature/*` import `store` for record types
and injected callbacks, not for queries during a request.

## 2. Where new code goes

Decision table — pick the row before creating a file:

| Task | Home | Contract |
| --- | --- | --- |
| New protection stage in the chain | `internal/feature/<name>` | `verdict.Stage`; exposes endpoints as `[]Route` |
| New hot-path helper (attribution, limit, page) | `internal/hotpath/<name>` | `verdict` interfaces only, never `store`/`management` |
| New management endpoint | `internal/management/dashboard` (or `agentapi`/`integrationapi`) | OpenAPI contract first, then handler |
| New host check or host tool | `internal/host/hostcheck`, `hostsetup`, `nftfw`, `hostcli` | Read-only, `contract/host-check.md` |
| New cluster sync record | `internal/cluster` + an `internal/app/cluster_*.go` adapter | `contract/cluster.md`, `Roster.Check` |
| New background loop / reload | `internal/app` (`LoopRunner`, `Reloadable`, `Cleaner`) | `lifecycle.go`, `App.New` |
| Rules source or effect | `internal/ruleset` (+ `internal/hub` for crowdsec) | `contract/rules` |
| Wire everything together | `internal/app` only | `App.New` |

Cross-feature imports are refused: `feature/A` never imports `feature/B` or
`app`; `hotpath/*` never imports `store` or `management/*`; `management/*`
never imports `feature/*` (the frozen legacy exceptions live in
`arch_test.go`). Features expose endpoints by returning `[]app.Route`, never
by importing `dashboard` or `agentapi`. If you need something from another
layer, put it in `internal/verdict` or a contract package.

## 3. Hot-path invariants

These are contracts, not style:

- **0 allocs/op** on the `monitoring` recorder's `record` — the common request
  (its path, ASN, referrer and rules already in the per-second top tables)
  must not allocate. The same holds for per-request structs and compiled
  lookup tables. Run
  `cd gateway && go test -run '^$' -bench Record ./internal/monitoring`; the
  `testing.AllocsPerRun(...) != 0` assertions are the hard gate.
- **No `time.Sleep`** on the request path. Timeouts come from `context.Context`
  and `EvalLimits`; periodic work is tickers in loops (`tick`, `every`).
- **No `fmt.Print*`** in `verdict`, `gate`, `feature/*`: log through an
  injected `log/slog` logger.
- **No `init()`** in `app`, `feature/*`, `verdict`. Wire explicitly in
  `App.New`. (`hotpath/caddymod` keeps Caddy's own module `init()`.)
- **Never block a request on storage**: events, incidents, audit entries and
  every SQLite write go to background writers through non-blocking sends (a
  full queue drops the record and counts it, never waits). Request-path code
  never runs a query or a write against `store`; the request path keeps its
  own state in memory. A failed evaluation is answered 503, never passed.
- **Fail closed on the request path**; never fail open on a timeout.
- **Build new → validate → swap → cleanup** for runtime changes; an in-flight
  request keeps the instance it started with.
- One `verdict.Request` per HTTP request, shared read-only along the chain.
- Contract changes (config, OpenAPI, wire payloads) start in `contract/` and
  must pass `make contracts-test`.

## 4. Fast feedback loop

Run from the repository root unless noted:

```sh
make gateway-unit          # fast loop: go test -short on ./internal/... except internal/app (< 15 s)
cd gateway && go test .    # module root guardrails: arch_test.go + quality_test.go (import boundaries, no init/fmt/Sleep)
cd gateway && go test -race ./internal/...   # race detector when concurrency changes (needs cgo, CGO_ENABLED=1)
golangci-lint run ./...    # v2 config at repo root: errcheck, errorlint, exhaustive, gocritic, gosec
cd gateway && go vet ./... # same as in make gateway-test; also run with -tags release
make gateway-test          # vet (dev and release tags) + full suite (internal/app split across processes)
```

Use `make gateway-unit` while editing and `make gateway-test` before a commit:
`internal/app` starts real gateways and measures time windows, so `gateway-test`
runs it in separate processes (`APP_TEST_PROCS`). `make gateway-bench` runs the
overhead benchmarks (`internal/gate`, `internal/hotpath/waf`, `internal/hotpath/caddymod`).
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
(`internal/platform/testport`), and many test backends take any port the kernel
gives. Docker is not needed for the Go tests.

## 5. Quality ratchets

`quality_test.go` computes a scorecard for `internal/` and enforces it on
every `go test .`. Current hard limits:

| Limit | Budget |
| --- | --- |
| File size | 0 files over 700 LOC |
| Function length | 0 functions over 150 LOC |
| Cyclomatic complexity | 0 functions over CC 25 |
| `internal/verdict` strict | complexity ≤ 15, function length ≤ 80 |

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
- Ship focused tests next to the code. A new `verdict.Stage` or `Component`
  needs focused unit tests; if it introduces a boundary, add it to
  `arch_test.go`'s rules and to the frozen legacy list only when it is
  pre-existing debt.
- If the package needs configuration, add the field to `contract/` first and a
  `Reloadable` implementation in `internal/app`; never read the file on the
  request path.

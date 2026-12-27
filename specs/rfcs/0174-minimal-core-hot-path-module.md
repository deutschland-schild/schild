---
id: RFC-0174
title: A Minimal Core. The Hot Path, the Storage and the Logs Become Modules
status: draft
tier: 3
area: gateway
issue: "#174"
pr: ""
updated: 2026-12-24
summary: The core keeps the mechanism only (module system, the Caddy app, the way of a config, the entry for commands). The request pipeline becomes the module hot_path, which holds the order of the checks and calls each feature through the one interface CalledFromHotPath of that feature. The storage, the logs, the jobs and the metrics become modules that others find. Websites come from the site blocks of the Caddyfile.
---

# RFC-0174: A Minimal Core. The Hot Path, the Storage and the Logs Become Modules

## 1. Problem & Goal

RFC-0153 made every feature a module and left the rest in `internal/core`: the gate, the store, the audit log, the events, the limits, the statistics, the checks of a Caddyfile. That core is the largest part of the gateway, and it knows the features by name. `core` imports `feature/cluster` in 11 files, `internal/core/modules.go` names the monitoring to stop it last, and `reqInfo`, the state of one request in the gate, has about 45 fields from eight topics.

A reader who wants to know what a module can rely on has to read all of it. The goal is a core that is small enough to reason about: it holds only what makes modules possible. Everything else is a module that hides something behind a small API. That something survives a reload, or that several modules need it, is no reason to put it in the core.

This RFC builds on RFC-0153 and changes what lies in its `core/`. It does not change what a request gets as an answer.

## 2. Scope & Non-Goals

- **In scope:**
  - The core as mechanism only, and a test that it imports no feature.
  - The modules `hot_path`, `storage`, `events`, `audit_log`, `jobs`, `metrics`, `preflight`, `blocked_addresses`.
  - `modules.FindRequired` and `modules.FindOrAbsent` in place of `modules.Find`; the step `Load` between `Connect` and `Start`.
  - The files `impl/for_<host>.go` (`for_cluster.go`, `for_caddy_config.go`, `for_preflight.go`) and the interface `CalledFromHotPath`.
  - The finished request in place of `reqInfo`.
  - Websites from the site blocks of the Caddyfile; `schild off`; `schild { name … }`; dynamic routes as a table in `schild.db`.
  - Modules that change and check their own part of Caddy's config.
  - `stream_close_delay` as a default, so that open WebSockets outlive a reload.
- **Explicitly out of scope:**
  - What a stage decides: the rules of the WAF, the scenarios of `behaviour`, the pages of the access lock and the browser check.
  - The contract of events, the contracts of the management APIs, the wire format of the group.
  - Site blocks for the dashboard or the APIs. Their listeners stay outside Caddy's HTTP app (`ADR-0007`).
  - The three kinds of data of RFC-0153 and the end of `schild.yaml`.

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/ingress-and-proxy.md` (`FEAT-01`: `schild off`, the name of a website, WebSockets over a reload), and the code location notes of every spec whose code moves. Behaviour stays where this RFC does not say otherwise.
- **Contracts / Schemas / OpenAPI:** `contracts/ingress-order.md` stays. `contracts/config/schild.schema.json` loses `ingress.unprotected_sites`. The contract of events stays as it is.
- **CLI / Config / UI:** the directive `schild` takes `off` and a block with `name`. No command changes.

### 3.1 Package tree

```text
gateway/internal/
  core/
    modules/            Build, Connect, Load, Start, Stop; FindRequired, FindOrAbsent
    state_pool/         state that outlives a reload
    caddymodule/        the Caddy app schild: loads the factories of the build
    caddy_config/       the way of a config: read, add, check, swap
    caddyfile_settings/ reads the settings of a struct from a block of the Caddyfile
    gateway_settings/   what an operator sets for the gateway itself
    gateway_of_config/  how a Caddy module finds the gateway of its config
    command_line/       how modules register their schild commands
    host_commands/      socket and lock file for commands on the host
    proxy_command/      `schild proxy`

  feature/
    hot_path/           the way of a request; others require it
      doc.go
      request_facts.go  finished_request.go  answer.go  inspection.go     the contract
      caddymodule/      handler, directive schild, wrapper around Caddy's listeners
      impl/
        for_caddy_config.go  no backend without schild, the wrapper in every server
        request_path/   the order of the checks as code one can read
        attribution/    address, proxies, website
        admission/      connections, requests, bodies under load, waiting page
        recheck/        several checks of the same request
        reload_socket/  one listening socket over every reload
    storage/            schild.db; others require it
    events/             queue, writing, incidents
    audit_log/
    jobs/
    metrics/
    waf/
      called_from_hot_path.go  what the hot path calls of waf with every request
      impl/for_cluster.go      what waf shares in the group
      caddymodule/  impl/  config/  ruleset/
    behaviour/  accesslock/  crawlers/  humancheck/  geo/  allowlist/
    monitoring/  bots/  cluster/  dashboard/  dynamic_routes/  export/ …
  lib/                  background_loops, own_listener (Listen and StopServer), ratelog, …
```

`caddy_config`, `caddyfile_settings`, `gateway_settings`, `gateway_of_config` and `proxy_command` are new names. The other names in `core/` existed before this RFC.

### 3.2 What lies in the core

| Part | Task |
| --- | --- |
| Module system | `Build`, `Connect`, `Load`, `Start`, `Stop`, the order of start and stop, the swap of the modules at a reload |
| `state_pool` | holds state of a module over a reload |
| Caddy app `schild` | loads the factories of the build and makes the modules from them |
| Way of a config | read the Caddyfile, add the parts of the modules, check, read the websites off the routes Caddy has built, swap or refuse |
| Entry for commands | modules register their `schild …` commands; socket and lock file on the host |
| Start, stop, reload | the life of the process |

- Before `Build` the core has two things: the data directory and the factories of the build. It opens no database and hands none on.
- `SchildCore` loses `Store`, `Audit`, `Events`, `Sites`, `Metrics`, `Loop`, `Listen` and every `For…` struct. Who needs one of them finds the module in `Connect`.
- Two parts of the hardening of Caddy's config stay in the core, because they belong to no module: Caddy's admin API listens on a mode-`0600` Unix socket in the data directory only (`ADR-0018`), and Caddy's storage root has a default in the data directory.
- A test holds the direction: `core` imports no feature. Its list of exceptions may only get shorter.

### 3.3 Modules and what they hide

Only modules that are new or whose cut changes. The other features stay as they are.

| Module | What it hides | State |
| --- | --- | --- |
| `hot_path` | the order of the checks, the admission under load, that no request passes unchecked; the counters of the requests | decided |
| `storage` | `schild.db`: open, transaction, upgrade, clean-up, space on the disk | decided |
| `jobs` | exactly one run per period, also in a group | decided |
| `metrics` | how the counters leave the gateway | decided |
| `preflight` | has commands only (`schild preflight`); each check lies with its owner in `feature/<name>/impl/for_preflight.go` | decided |
| `events` | queue, writing, incidents; builds the event of a request from the finished request | decided |
| `audit_log` | the entry stands in the same transaction as the change; not required | decided |
| `waf` | rules, transaction, bounded slots, evaluation, exceptions; hits per rule and the time of an inspection | decided |
| `dynamic_routes` | routes as a table in `schild.db`, Caddyfile text made from it | decided |
| `cluster` | the mesh and the membership; it names no feature | decided |
| `blocked_addresses` | the addresses and networks that the owner of a website has blocked for it | decided |

- `core/stats` dissolves: the counters of the requests belong to the hot path, hits per rule and the time of an inspection to `waf`.
- There is no list of required modules. A module is required when another one looks for it with `FindRequired`.

### 3.4 Rules for every module

- **A module finds others in `Connect` only.** Two functions, one for each intention, take the place of `Find`:

  ```go
  // core/modules

  // FindRequired returns the one service that is a T. A build without one is refused.
  func FindRequired[T any](others Others) (T, error)

  // FindOrAbsent returns the one service that is a T, or absent in a build without one.
  func FindOrAbsent[T any](others Others, absent T) (T, error)
  ```

  - The value for "not there" comes from whoever defines the interface, for a feature the hot path calls from that feature (`crawlers.NoCrawlers`). The core hands it on and does not know what it means.
  - Two modules of a build for the same task are an error in both functions.
  - In the released binary every search finds the real module. Nobody looks for a module during a request.
  - Features ask each other the same way: `humancheck` finds `bots` in its own `Connect` and asks it itself. The hot path does not pass answers between them.
- **Every module of the build runs** (RFC-0153). The core has no checks for a module that is missing.
- **Four steps until a module works:**

  | Step | What the module does | Knows other modules | May refuse |
  | --- | --- | --- | --- |
  | `Build` | makes the service from its settings | no | yes |
  | `Connect` | looks up the modules it needs and keeps them | yes | yes |
  | `Load` | reads what it has stored into memory, through the storage | yes | yes |
  | `Start` | begins background work and opens listeners | yes | no |

  ```go
  // core/modules

  // LoadsStoredState is a service that reads what it has stored before it starts.
  type LoadsStoredState interface {
      // Load is called once, after Connect of every module and before Start of any.
      // An error refuses the config.
      Load(ctx context.Context) error
  }
  ```

  - In `Connect` a module only wires; nobody calls another module there. So the order of the modules never counts in the first two steps.
  - The storage opens the database in its `Build`. At a reload a module takes its state out of the `state_pool`, and `Load` reads nothing again.
- **Before `Build`, reading only.** Factories and host commands sometimes need stored data before any module exists. The package of `storage` offers an open for reading, for a data directory. Writing starts in `Build` at the earliest: the storage upgrades its database there, and `cluster` writes its directory.
- **Management and visitors stay apart.** The dashboard and the APIs keep their own listeners outside Caddy's HTTP app and never become site blocks.

### 3.5 Files named `for_<host>.go`

What a module does for a host lies in its `impl`, in a file named after the host (decided on 2026-12-24; before, it was a folder `for_<host>` next to `impl`).

1. *The host defines the contract.* The interface lies in the package of the host (`dashboard.ProvidesDashboardEndpoints`), and next to it the value for "not there" where one is needed.
2. *The service fulfils it,* in `impl/for_<host>.go`. The file holds the method of the contract and what is there for it alone, such as the handlers of the endpoints. It is the inside of the module, so it may use all of the service.
3. *The guards at the end of the file of the service* are the one list of what the module can do. A test checks that a file `for_<host>.go` exists exactly when a guard names an interface of that host.

```go
// feature/crawlers/internal/for_cluster.go
func (s *CrawlersService) SharedValues() []cluster.SharedValue {
    return []cluster.SharedValue{{Key: StoreKey, Depth: 2, Take: s.TakePolicies}}
}
```

- **When it gets large,** the part that stands for itself becomes a package below `impl` that is named after what it holds, not after the host: `accesslock/internal/served_routes`, `humancheck/internal/interstitial_page`, as `monitoring/internal/host_sampler` is today. It is a package of its own, so it gets values and no service. The method of the contract stays in `impl/for_<host>.go` and calls it. So `for_` is the name of a file only, never of a folder.
- **No folder `for_<host>` next to `impl`.** As a package of its own it could not import `impl`, so it needed an interface of the feature to reach the service, a constructor and a method that handed it out: three places for one call.

| File | Host | Holds |
| --- | --- | --- |
| `for_dashboard_api.go`, `for_agent_api.go`, `for_integration_api.go` | the API | the endpoints of the feature (RFC-0153) |
| `for_cluster.go` | `feature/cluster` | what the feature shares, and how it moves received data into its own structure |
| `for_caddy_config.go` | `core/caddy_config` | the rules of the feature for Caddy's config, and the site blocks it adds |
| `for_preflight.go` | `feature/preflight` | the checks of the feature before a start |

The hot path has no such file: it calls `CalledFromHotPath` (section 3.6).

### 3.6 The hot path

The hot path owns the order of the checks. It stands as code in one place, `impl/request_path`. What a check does belongs to its feature.

- **No `for_hot_path` folder** (decided on 2026-12-24). The hot path knows every feature it asks by name, so it needs no contract of its own for them. It calls the feature through its API, as every module calls another one: `hot_path/internal` imports the top package of the feature and finds it in `Connect`.
- **`CalledFromHotPath`.** The API of a feature for the hot path is one interface. It has this name in every feature and lies in `called_from_hot_path.go` in the top package of the feature, with the value for "not there" next to it. It is the list of the methods that run with requests, and a search for the name shows them for the whole project. The service implements it, and the code lies in `impl`.

  ```go
  // feature/waf/called_from_hot_path.go
  type CalledFromHotPath interface {
      // Inspect must not wait, and asks no third party (ADR-0003).
      Inspect(r *http.Request, facts hot_path.RequestFacts) (hot_path.Inspection, error)
  }

  // NoWAF inspects nothing. It stands for the module in a build without it.
  var NoWAF CalledFromHotPath = noWAF{}

  // feature/hot_path/internal: finds it in Connect
  waf, err := modules.FindOrAbsent(others, waf.NoWAF)
  ```

- **Four kinds of call,** each with one verb. A stage is one place in the order:

  | Verb | What the feature does | Features |
  | --- | --- | --- |
  | `Lookup` | gives a fact about the request | `geo`, `allowlist` |
  | `Answer` | can answer the request itself | `accesslock`, `blocked_addresses`, `crawlers`, `humancheck`, `behaviour` |
  | `Inspect` | checks the request with its body | `waf` |
  | `Finished` | learns at the end what became of the request | `monitoring`, `behaviour`, `events`, the counters |

- A stage returns one of three results: nothing, "answered", or "would have blocked" with a reason and a source. The third is the same for every stage: the WAF in observe mode, a rate limit that is only observed. These types lie in the top package of `hot_path`.
- **The imports have no cycle.** `hot_path/internal` imports the top package of a feature. The feature imports the top package of `hot_path` for `RequestFacts` and the results. The top package of `hot_path` imports a feature only for a type that stands in `RequestFacts` (`geo.GeoInfo`), and such a feature needs nothing of the hot path.
- Only the listeners at the end are a list without an order. The hot path cannot name them, so it defines their interface itself, and a listener registers.
- **One rule shows what runs with every request:** during a request the hot path calls a feature through its `CalledFromHotPath` only, and imports of a feature only the top package. An import test checks the second part.
- **What passes between stages.** No free bag travels on the request. Three ways are enough:
  - *Facts of the request* (`RequestFacts`): address, country, website, time. Only the hot path writes them.
  - *Visible return values:* when a later stage needs the result of an earlier one, the handover stands in the code of the order.
  - *Direct questions:* a feature that needs an answer of another one asks it itself.
- **State of a stage for one request.** A stage that needs something of this request again later returns an object with its notes at the first call. The hot path keeps it and calls it again, and does not look inside. `behaviour` works this way today: `Check` returns a `WatchedRequest`, and the gate calls `Inspected` and `Done` on it.

### 3.7 The boundary to the WAF

The hot path rules how a body is read under load. `waf` rules what happens to the bytes.

| Step | What happens | Belongs to |
| --- | --- | --- |
| 1 | Is the announced size over the hard limit? Then refuse. | hot path |
| 2 | May this address send a body now, or is the gateway full? | hot path |
| 3 | Open a transaction with Coraza. | `waf` |
| 4 | Run the headers through the rules, on a bounded slot, with a time limit. | `waf` |
| 5 | Read the body. A guard of the hot path counts bytes and speed, the bytes land in the transaction. | both |
| 6 | Run the body through the rules. | `waf` |
| 7 | Evaluate: rules that matched, the effect for the website, exceptions. | `waf` |
| 8 | Block or let through. | hot path |
| 9 | Take the body out of the transaction, close it, hand everything to the backend. | hot path |

- For step 5 the hot path puts its guard around `r.Body` before it calls the WAF, and the WAF reads as usual. The guard needs no callback: counting, rate and timer lie in its `Read`.
- The hard limits (`Limits`, `LimitError`, `Precheck`, `HasBody`, `CopyBody`) move from the contract of `waf` to the admission of the hot path, because they hold without rules too.
- When nobody inspects, the hot path holds the body itself in a plain buffer, as the way without rules does today.

  ```go
  // feature/hot_path

  // Inspection is what the rules found, and the body they read.
  type Inspection interface {
      Findings() []events.MatchedRule
      Body() (io.Reader, error)
      Close() error
  }
  ```

- *Found in the code, to add to this sketch:*
  - `waf` has to say when its temporary files are gone. At a timeout that happens after the call has returned, in a goroutine of its own.
  - `Inspect` returns typed errors, so that "reading failed" and "evaluation failed" differ.
  - `Inspection` also gives the bytes read, the names of the parameters and its own inspection time. The hot path cannot measure that time around the call, because it excludes reading and waiting.

### 3.8 The finished request

Every request has one record. It goes with the request through every stage, the log is written from it at the end, then it is gone. The gateway keeps no other state per request.

- Only the hot path writes it. A stage says its result, the hot path enters it.
- Its fields are general, or they belong to one feature and carry its name as a prefix (`WAFScore`). A test checks it. *Said on 2026-12-23:* a few fields of a feature are fine, and so is a general list of labelled values. Which of the two is settled when it is built.

  ```go
  // feature/hot_path
  type FinishedRequest struct {
      Facts      RequestFacts          // who, which website, when
      Outcome    Outcome               // let through, blocked, would have blocked
      Sources    []string              // who decided
      Findings   []events.MatchedRule  // what the inspection found
      Logged     bool                  // whether an event is written for this request
      Status     int
      Duration   time.Duration
      Inspecting time.Duration
      BytesIn    int64
      BytesOut   int64
  }
  ```

- `reqInfo` splits into three parts:

  | Part | Owner | Fields of today |
  | --- | --- | --- |
  | Finished request | hot path, public | `start`, `eventID`, `requestID`, `client`, `geo`, `allow`, `site`, `decision`, `status`, `incident`, `mode`, `wafTime`, `upstreamDur`, `forwarded`, `waiting`, `checkedPaths`, and the rules that matched |
  | Working state | hot path, private | `sw`, `body`, `admission`, `waitAdmission`, `closeNow`, `quiet`, `recheck`, `seq`, `left`, `req`, `end`, `joined`, `aggKey`, `siteKnown` |
  | State of the stages | the feature | `analysis`, `hits`, `params`, `limit` with `waf`; `watched`, `wouldRL` with `behaviour`; the four `crawler…` fields with `crawlers` |

- **How the log is made.** The event stays the same. The function that builds it (`emit` in `gate/bookkeeping.go`) moves into the module `events` and reads the finished request. `waf` returns its hits in the type of the event already, `events.MatchedRule`; the hot path appends the list and does not look inside. This type is the one thing the hot path imports of a module that listens.
- **Whether an event is written** decides the hot path, and enters it as `Logged`. So `monitoring` does not depend on `events` having had its turn before.
- **Not complete yet.** `monitoring` gets 28 fields per request today (`monitoring.Request`). Missing above and general: host, path, method and User-Agent, the network (`ASN`, `ASOrg`, `NetClass`), the backend and its time, whether the request timed out, was rechecked or saw the waiting page, and the number of the event, which `Logged` does not replace. Missing and owned by a feature: the class of the outcome (`BlockedWAF`, `BlockedBehaviour`, `BlockedCrawler`, `Challenged`, `RateLimited`), the detection and the score of the WAF, the observed rate limit of `behaviour`, the crawler of `crawlers`. They become fields with the prefix of their feature, or entries of a list of labelled values. The hot path stays the only one that writes: it knows every stage by name and enters what the stage returns.
- **Listeners** run after the answer and still inside the request. They must not slow it down: writing goes through a queue, as today.

### 3.9 Websites and the way of a config

Every website comes from a site block of the Caddyfile. Schild does not match host and path a second time; Caddy does that.

```text
shop.example {
    schild                  # a website with the name of the first host
    reverse_proxy app:8080
}

intern.example {
    schild {
        name intranet       # a fixed name, whatever the host
    }
    reverse_proxy intra:8080
}

status.example {
    schild off              # without Schild on purpose
    reverse_proxy status:8080
}
```

- **A website is its name** (decided on 2026-12-23). A site block that gets another host and has no `name` is a new website: its locks, settings and numbers do not move with it, and the website before is gone. With `name` a block keeps its website whatever its hosts are.
- `schild off` takes the place of the setting `ingress.unprotected_sites`. The setting goes without a translation (decided on 2026-12-23): `schild.yaml` is on its way out. A site block that reaches a backend and has neither `schild` nor `schild off` stays an error of the config.
- **A config always goes the same way,** at a start and at every reload:
  1. The core reads the Caddyfile of the operator.
  2. It asks the factories of the build for their site blocks and adds them. The modules do not exist yet.
  3. Caddy's adapter makes JSON from the text. Every module changes its own part (`ChangesCaddyConfig`), then every module checks the result (`ChecksCaddyConfig`). The core checks the addresses of all listeners against each other.
  4. Caddy builds its routes. The app `schild` walks them and tells each handler which website it belongs to.
  5. The modules are built, connected, loaded and started. When a step fails, the old config stays in force.
- **Modules may add Caddyfile text,** under three conditions: the core keeps the text per module, and what an operator sees names the module above each part; a module adds site blocks only, no global options and no new ports; two modules that name the same host are refused, and the error names both.
- **Modules may change Caddy's JSON,** not only check it. Two passes: first every module changes, then every module checks the end result. So every check sees the finished config, and the order of the modules counts only when two change the same place. Both hooks are on the factory, because no module exists while a config is checked.

  ```go
  // core/modules

  // ChangesCaddyConfig is a factory that sets its own part of the Caddy config.
  type ChangesCaddyConfig interface {
      ChangeCaddyConfig(next map[string]any) error
  }

  // ChecksCaddyConfig is a factory that refuses a Caddy config. running is nil at a start.
  type ChecksCaddyConfig interface {
      CheckCaddyConfig(next []byte, running []byte) (warnings []string, err error)
  }
  ```

- **Who owns which rule** of today's `core/caddymodule` and `core/operator_caddyfile`:

  | Rule | Owner |
  | --- | --- |
  | No backend without `schild` | `hot_path`: it is its guarantee, and `schild off` is its directive |
  | The wrapper around the connections in every server; 0-RTT off; `Server` and `Via` hidden | `hot_path` |
  | The admin API on a private socket only; the default of the storage root; addresses and sockets | core |
  | `acme_server` refused; a DNS token that cannot be used | `certificates` (decided on 2026-12-25, before: core and `preflight`) |
  | Two different `rules` of one website | `waf` (2026-12-25, before: core) |
  | Log files that Caddy does not rotate | `servercheck` (2026-12-25, before: core) |
  | Shared storage, ticket keys, the grace period at the end, PROXY protocol | `cluster` |
  | A locked website keeps its routes | `accesslock` |
  | Findings about the host | their owners, through `preflight` |

- **Dynamic routes** go the same way. They are a table in `schild.db`; the file `routes.json` goes. The factory of `dynamic_routes` opens the table for reading, makes site blocks from it and gives them in step 2. A changed route triggers a reload.
- **A reload loses no request:** the listening socket stays the same over every change of the config. The code lies in `feature/hot_path/internal/reload_socket`. This holds on Linux, the target system. On a Mac single connections can break under load, which is accepted (decided on 2026-12-26).
- **Open WebSockets outlive a reload.** Schild sets `stream_close_delay` to 5 minutes in every `reverse_proxy` that has none. A value of the operator always wins. It holds for every site block, because a reload replaces the whole config: a changed dynamic route would otherwise end the WebSockets of the operator's websites. The rule lies in `hot_path/internal/for_caddy_config.go`.
  - Caddy has no metric for it. The hot path counts itself, because it holds every request until its stream ends: open streams per website, how many of them on a replaced config, and streams a reload ended.
  - A stop of the process does not wait for this delay and cuts the streams.
- **A stop always ends.** Schild sets `grace_period` to 30 seconds, in a group as today and outside one too (decided on 2026-12-23). Without it Caddy waits without limit for running requests, and a WebSocket over HTTP/2 or HTTP/3 counts as one. Proposed: the rule lies in `hot_path/internal/for_caddy_config.go`, and a value of the operator wins.

### 3.10 Where today's folders of the core go

| Folder today | Goes to |
| --- | --- |
| `modules`, `state_pool`, `command_line`, `host_commands` | stay |
| `operator_caddyfile` | core, way of a config |
| `caddymodule` | splits: the app and the way of a config stay; the handler and the wrapper around the connections go to `hot_path`; the rules go to their owners (3.9) |
| `sites` | the way of a config reads the websites off Caddy's routes; the counters per website go to `monitoring`; the rest goes |
| `config_file` | goes |
| `gate`, `limits/connlimit`, `limits/waitpage`, `memlimit` | `hot_path` |
| `eventlog` | `events` |
| `auditlog`, `audit_command` | `audit_log` |
| `store` | `storage`; the tables go to the features that own them |
| `storage/retention`, `diskbudget` | `storage` |
| `jobs`, `metrics` | modules of their own |
| `stats` | dissolves: `hot_path` and `waf` |
| `start_checks` | `preflight`; each check goes to its owner |
| `status_command` | a module of its own with one command |
| `dashboard_access` | `feature/dashboard` |
| `ratelog` | `lib` |

### 3.11 Found in the code

Found by reading the code, and decided or proposed as each point says. Nothing here is built or tried.

- **`events` and `audit_log` as modules** (decided on 2026-12-23). Code that stays in the core writes one entry, `config.apply`. For it the core gets one interface in `core/modules` (working name `RecordsAppliedConfig`) that `audit_log` fulfils. Three entries of host commands belong to `dashboard` and `cluster` and move there. `audit_log` finds the storage with `FindRequired`, because a change and its entry lie in one transaction. *Decided on 2026-12-23:* `audit_log` is not required. As today, a change runs without a log in a build that has none.
- **The order of start and stop.** Today `internal/core/modules.go` names the monitoring, so that it stops last. *Decided on 2026-12-23:* two enums in the core, `StartSlot` and `StopSlot`, and no abstraction above them. The order of the entries in an enum is the order. A slot may carry the name of the module it is for: a right order counts more than a core that knows no name. The core still imports no feature. Every module names both of its slots itself, and the core only orders by them.

  ```go
  // core/modules/slots.go

  // StartSlot says when a module starts. The slots start in the order they stand here.
  type StartSlot int

  const (
      StartSlotStorage StartSlot = iota + 1
      StartSlotAuditLog
      StartSlotEvents
      StartSlotCluster
      StartSlotMonitoring
      StartSlotListeners // take events or finished requests: export, …
      StartSlotFeatures  // everyone else, no order among them
  )

  // StopSlot says when a module stops. The slots stop in the order they stand here.
  type StopSlot int

  const (
      StopSlotFeatures   StopSlot = iota + 1 // nobody answers any more
      StopSlotEvents                         // writes the last event
      StopSlotListeners                      // have seen the last event
      StopSlotCluster                        // its loops read the numbers of the monitoring
      StopSlotMonitoring                     // closes the files the numbers go to
      StopSlotAuditLog
      StopSlotStorage                        // closes schild.db
  )

  type SchildService interface {
      StartSlot() StartSlot
      StopSlot() StopSlot
      Start()
      Stop()
  }
  ```

  - Both methods are part of `SchildService`, so a module without a slot does not compile. The enums start at 1, and the core refuses the zero value at `Build`.
  - The two orders are not mirror images: `events` starts early and has to end before the listeners, so that they see the last event. That is why there are two enums.
  - Which entries the enums have follows today's order in `core/run.go` and `internal/core/modules.go`. It is not tried.
  - The node of the group fits into one slot. Today it stops and closes at two points, because its loops read the numbers of the monitoring and `cluster.db` is used until late (`behaviour`, the jobs). One `Stop` that cancels, waits for its loops and closes is enough when it stands after the features and before the monitoring.
  - `Load` needs no order of its own: no module needs the open node while it loads, only the identity of the gateway, which is readable before any `Build`. The records and routes of the group are empty until the node has started, and their readers expect that.
  - Considered and dropped: an order derived from who found whom in `Connect` (`bots` and `monitoring` find each other), three general slots early, normal, late (two modules in one slot have no order), and one type for both directions.
- **The rest of `cluster` in the core.** Four files stay after `for_cluster`. The core joins the group before any module is built, and that join writes into the cluster directory. Proposed: `cluster` offers a function that only reads the identity from a data directory; others find `cluster.HasGroup` with `FindOrAbsent(others, cluster.Alone)`; the writing part of the join moves into `Build` of `cluster`, opening the node into `Load`, its start into `Start`. `InService` and `Leaving` become a stage of the hot path. *Agreed on 2026-12-23:* the split over `Build`, `Load` and `Start`.
  - Found in the code afterwards: the join runs once today, at the start of the process. `Build` runs at every reload, next to the open node. So the join belongs to making the state in the `state_pool`, which happens once, and a `Build` at a reload takes the node from there.
  - The join writes nothing when name, address and key are the same. With a changed name or address it writes a new member entry, and with another secret it moves the whole directory; after a config that is refused later, that stays.
  - Reading the identity creates `cluster.db` and runs its schema today. The function for "before `Build`, reading only" has to open it for reading.
- **A locked website at a reload.** *Decided on 2026-12-23:* two parts with one task each, in place of `LocksWebsites`.
  - The comparison of two configs is an ordinary check on the factory of `accesslock` (`CheckCaddyConfig`, in `accesslock/internal/for_caddy_config.go`). The factory reads the list of the locks from `schild.db`, opened for reading: a lock is stored before it is in force.
  - Holding still is an interface on the running service. Between the two calls every change of a lock waits until the reload is through. It is not refused, and requests are checked as before.

    ```go
    // core/modules

    // PausesChangesDuringReload is a service that changes nothing of its own while
    // a config is checked and swapped.
    type PausesChangesDuringReload interface {
        PauseChanges()
        ResumeChanges()
    }
    ```

  - A reload: `PauseChanges` on every running service that has it; every factory changes, then every factory checks; swap or refuse; `ResumeChanges` in every case.
  - Considered and dropped: one hook that checks and holds, `HoldForReload(running, next) (release func(), err error)`. It was the one check that did not lie on a factory.
  - Checked in the code: every lock is in `schild.db` before it is in force, the maintenance mode and a lock received from the group too. It is one row, `access_protections_v1`. Two things to mind: loading it today rewrites old maintenance entries, which a reader has to do in memory; and the row also holds the session key and the password hashes, more than the check needs.
  - Today's comparison needs more than the JSON, because it matches websites by their hosts over several blocks. With "a website is its name" that goes (3.13, question 10).
- **Addresses blocked for one website.** Of the four routes of the integration API, `GET /blocks`, `POST /blocks` and `DELETE /blocks/{id}` belong to `blocked_addresses`, and `POST /blocks/{incident}/release` to `behaviour`; each module brings its own through `impl/for_integration_api.go`, and URLs and format stay. The list holds no automatic blocks today, although `integration.openapi.yaml` promises them: an older gap, and the day it closes one place has to know both modules. The blocks themselves (an address or a network, set by the owner of the website over the integration API) lie in `behaviour` and do not use its engine. *Decided on 2026-12-23:* a small module `blocked_addresses` with a stage of its own, next to `allowlist`, which stays as it is. Blocks of clients stay in `behaviour`, and so does `ReleaseIncident`. That an own address is never blocked stands in the order of the hot path: it asks `allowlist` first and `blocked_addresses` only otherwise. Considered and dropped: `accesslock` (it never blocks single clients), and one module for both lists.
- **The measurement of the server** (decided on 2026-12-23) stays in `monitoring`, as `monitoring/internal/host_sampler`. Only one link turns: `monitoring` defines a small interface for name, kernel and architecture, and `servercheck/internal/for_monitoring.go` fulfils it.

### 3.12 Order of the work (proposed)

The order is free; this one keeps every step small. Each step is a commit or a few, and every commit builds and passes the tests.

1. `FindRequired`, `FindOrAbsent` and `Load`; `Find` goes.
2. `storage`, `jobs`, `metrics` as modules; the core opens no database.
3. `events` and `audit_log`.
4. `hot_path`: first the module with today's gate inside, then one stage after the other behind the `CalledFromHotPath` of its feature, the WAF last. Then `reqInfo` splits.
5. The hooks for Caddy's config and the files `impl/for_caddy_config.go`.
6. Websites from site blocks; dynamic routes as a table.
7. `cluster`: `for_cluster`, then its rest out of the core.
8. `preflight`; `core/stats` dissolves.

### 3.13 Open Questions for Review

1. *Order of start and stop:* Answered: two enums in the core, `StartSlot` and `StopSlot` (3.11). Checked in the code: the node of the group fits into one `StopSlot`, before the monitoring, and `Load` needs no order. Open: a reload, where `EndCalls` does not run today.
2. *May `Build` of `cluster` write the cluster directory?* Answered: yes. The writing part of the join lies in `Build`, opening the node in `Load`, its start in `Start`.
3. *Is `audit_log` required?* Answered: no (3.11).
4. *An address blocked for one website:* Answered: a module of its own, `blocked_addresses` (3.11).
5. *Holding the locks over a swap:* Answered: `PausesChangesDuringReload` on the running service, and the comparison as a check on the factory (3.11).
6. *A stream on a replaced config:* Answered for the risk: 5 minutes are enough (threat 6). Checked in the code: a request keeps the set of modules it began with, and what it reports at its end lands in the living state, because `monitoring` and `behaviour` keep theirs in the `state_pool`; long downloads go this way today. The condition for this RFC: the module `events` keeps its queue in the `state_pool` too. `behaviour` counts such a request with the settings of the config before.
7. *WebSockets over HTTP/2 and HTTP/3* are not hijacked. At a reload `stream_close_delay` holds for them as for the others. At the end of the process Caddy waits for them as for running requests: without a `grace_period` without limit, and Schild sets one (30 seconds) in a group only. Answered: 30 seconds outside a group too (3.9). Read in the code, not tried.
8. *`ingress.unprotected_sites` in an existing `schild.yaml`:* Answered: it goes, nothing translates it.
9. *The number of this RFC.* Answered: 0174, the number of its issue.
10. *What a check of a config gets.* Today's check for locked websites needs the JSON, the site blocks of the Caddyfile text and the websites with their hosts, because it finds the routes of a website by matching hosts. With "a website is its name" the question is only whether the website with that name is still there. Proposed: the core writes the name into the JSON of every `schild` handler before the checks run, as `BindWebsites` does today with the field `website`; then every check can do with the JSON, and `CheckCaddyConfig(next, running []byte)` stays. *Decided on 2026-12-23:* strict as today. While a website is locked, its routes stay unchanged: the check compares the JSON of the routes of that website in the running and the next config, and who wants to change them lifts the lock first. "The handler with that name is still there" alone is not enough: content served before `schild`, a `file_server` in a `route` block, would open the website without a backend. Inferred from the code, not tried.
11. *What a listener learns of a feature.* Both ways are fine: fields with the name of the feature as a prefix, or a general list of labelled values (3.8). Settled when it is built.

## 4. Acceptance Criteria

Each criterion maps 1:1 to at least one automated test in the implementation PR.

- **AC-1:** *The core imports no feature.* Given the architecture test in `gateway/`, then no package under `internal/core` imports a package under `internal/feature`, and the list of exceptions is empty.
- **AC-2:** *The hot path imports contracts only.* Given the same test, then `feature/hot_path` imports of every other feature only the top package, and during a request it calls a feature through its `CalledFromHotPath` only; no feature has a `for_hot_path` folder.
- **AC-3:** *A required module is named.* Given a build without `hot_path` or without `storage`, when a config loads, then the load is refused with an error that names the missing module.
- **AC-4:** *A build without a stage runs.* Given a build without `crawlers`, when a request arrives, then it passes that stage as if the module had nothing to say, and every other stage runs.
- **AC-5:** *No stage is absent in the released build.* Given `caddyplugin/standard`, when the hot path has connected, then none of its stages is the value for "not there".
- **AC-6:** *`Load` may refuse.* Given a module whose `Load` returns an error, when a reload runs, then the running config and its modules stay in force; and at a start the process ends with that error.
- **AC-7:** *Requests get the same answer.* Given the existing tests of the gate and the contract vectors of events, when they run against `hot_path`, then every answer and every event is the same as before.
- **AC-8:** *The finished request names its features.* Given `hot_path.FinishedRequest` and `hot_path.RequestFacts`, then every field that only one feature fills carries the name of that feature as a prefix, and the others name no feature.
- **AC-9:** *No backend without `schild`.* Given a Caddyfile with a site block that reaches a backend and has neither `schild` nor `schild off`, when `validate` or `reload` runs, then the config is refused; with `schild off` it loads, and requests of that site reach no stage.
- **AC-10:** *The name of a website.* Given `schild` in a site block, then the website has the name of the first host; given `schild { name intranet }`, then it has that name.
- **AC-11:** *Change, then check.* Given two modules of which one changes Caddy's config and the other checks it, then the check sees the change whatever the order of the modules; and an error of a check refuses the config.
- **AC-12:** *Two modules, one host.* Given two modules that add a site block for the same host, then the config is refused and the error names both modules.
- **AC-13:** *A locked website keeps its routes.* Given a website with an active access lock or maintenance mode, when a reload drops or unprotects it, then the reload is refused, and so is a reload that changes any route of that website; and a lock set while a reload runs waits until the swap is over.
- **AC-14:** *Dynamic routes.* Given a route that is added or changed over the API, then it is in the table of `schild.db`, it outlives a restart, and the change triggers a reload that loses no request; and a `routes.json` in the data directory is not read.
- **AC-15:** *WebSockets over a reload.* Given a `reverse_proxy` without `stream_close_delay` and an open WebSocket, when a reload runs, then the WebSocket stays open; and a `reverse_proxy` with a value of its own keeps it.
- **AC-16:** *A stop always ends.* Given a gateway outside a group with an open WebSocket over HTTP/2, when the process is told to stop, then it ends within the grace period of 30 seconds.
- **AC-17 (Error / boundary case):** *An error in a stage.* Given a stage that returns an error, then the hot path answers as the gate does today for that stage, and the existing tests for it pass unchanged.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:**
  - The data path and the management path stay apart (`ADR-0007`); this RFC adds no listener and no route.
  - No new personal data. The finished request holds what `reqInfo` holds today, and it lives as long as the request.
- **Hot-path impact:**
  - Modules are looked up while a config is built, never per request. A stage is one interface call.
  - No synchronous SQLite write per request: no method of a `CalledFromHotPath` writes to the storage, and listeners write through a queue (`ADR-0002`, `ADR-0003`).
  - The guard around a body, the bounded slots of the WAF and its time limits stay as they are.
- **Failure mode & rollback:**
  - A config that fails in `Build`, `Connect`, `Load` or a check is refused as a whole, and the running one stays.
  - The work goes in the steps of 3.12. A step that does not hold is taken back alone.
  - The routes of an existing `routes.json` are not taken over (decided on 2026-12-23). The file is not read any more.
- **Threat model (required for Tier 3):**
  - *Threat 1 — A stage is silently missing.* A wiring error leaves a check out, and requests pass unchecked. **Mitigation:** every stage is a named field of the hot path, filled in `Connect` or the config is refused; the value for "not there" exists only for a build without the module, and a test refuses it in the released build (AC-5).
  - *Threat 2 — A module takes the protection off a website through Caddy's config.* Changing the JSON could remove the `schild` handler of another site. **Mitigation:** every change comes before every check, and "no backend without `schild`" checks the end result (AC-9, AC-11). Modules are compiled in and reviewed; none is loaded at run time.
  - *Threat 3 — A module's site block takes over a host.* **Mitigation:** site blocks only, a host claimed twice is refused (AC-12), and the full check runs on the combined text.
  - *Threat 4 — A lock is lost between check and swap.* **Mitigation:** changes of locks wait from before the check to the end of the swap (`PausesChangesDuringReload`, AC-13).
  - *Threat 5 — Slow or blocking work moves into the request.* A feature could call its service, and through it the database, from its stage. **Mitigation:** the one interface `CalledFromHotPath`, which a reviewer reads as the list of what runs with requests (AC-2), and the existing tests for allocations and time per request. Since 2026-12-24 no import rule stands behind it: the code of a stage lies in `impl`, which may import the storage.
  - *Threat 6 — A stream outlives its checks.* A WebSocket that stays open for 5 minutes after a reload runs on the config before: what the new config changes for its website (a site that is gone, a `schild off` that became `schild`) does not reach it until the delay ends. **Accepted on 2026-12-23:** at most 5 minutes on the config before are enough, and a reload does not end the streams of a website it locks or removes. An operator who needs less sets `stream_close_delay` for that `reverse_proxy`. Today a reload ends such a stream.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`mise run //contract:test:vectors`): events unchanged; the configuration schema without `ingress.unprotected_sites`
  - [ ] Go architecture, unit and race tests (`mise run test`, `mise run //gateway:test:race`)
  - [ ] Dashboard checks (`cd dashboard && pnpm check`): the dashboard API is unchanged
  - [ ] System / load test (`tests/testlab/`): reload under load, WebSockets over a reload
- **Living Feature Spec(s) to update:** `specs/features/ingress-and-proxy.md` (`FEAT-01`), and the code location notes of every spec whose code moves
- **Architecture docs to update:** `gateway/ARCHITECTURE.md`; `gateway/CODING_GUIDELINES.md` (the files `for_<host>.go`, `CalledFromHotPath`, `FindRequired` and `FindOrAbsent`), with the step that builds each
- **German user docs to update:** `docs/gateway/` (`schild off`, the name of a website, WebSockets over a reload in `02-betrieb.md`)
- **ADRs created or superseded:** a new ADR with the acceptance of this RFC, for the rules that last: the core is mechanism only and imports no feature; the host defines the contract, and a module fulfils it in `impl/for_<host>.go`; during a request the hot path calls a feature through its `CalledFromHotPath` only. An ADR has no draft state, so there is no file yet.

## 7. Progress

State of the branch `rfc/schild-core-caddy-module`. What turned out different from this RFC while it was built stands under the step.

- The four steps of the module system were built one after the other. Each box there is ticked for a step that is committed, builds and passes the whole suite.
- From "Out of the core" on, the steps are built side by side and land when they build. A box there is ticked for a step that is committed and builds. The whole suite runs next to the work and at its end, and what it finds is fixed in later commits. The state of the tests stands at the end of this section.

**The module system**

- [x] `modules.FindRequired` and `modules.FindOrAbsent`; `modules.Find` goes
  - Only tests call `FindRequired` so far. Every lookup of today can go on without the other module; the first required ones come with `feature/storage` and `feature/hot_path`.
  - `FindOrAbsent` returns the value for "not there" together with an error too, so a `Connect` that joins several errors never calls a nil value.
  - The core puts the ID of the module in front of an error of `Connect`, as it does for `Build`. An operator then reads which module misses what.
  - Deviation: some callers pass `nil` as the value for "not there", because their nil check decides on the answer of an endpoint or on work that is not begun, or because the interface is large. Left for later steps:
    - The gate asks with `nil` for all its features, also where `geo.NoGeo` and `allowlist.NoAllowlist` exist. The stages of `hot_path` bring their own values.
    - `cluster` asks with `nil` for `SharesBlocks` and `SharesCounts`: it then registers no handlers and does not wait for counts. `for_cluster` settles this. It also asks with `nil` for `waf.Rules`.
    - `agentapi`, `dashboard` and `integrationapi` ask with `nil` for what decides on the answer of an endpoint (blocks, rules, rule repositories, pages, the switch of the agent API), and `crawlers`, `monitoring`, `agentapi` and `dashboard` for the bot catalogue. In `crawlers`, an empty catalogue would drop the rules as unknown. No step is planned for these.
  - `servercheck.NoHostReports` answers the question for a peer's digest with an error. With an empty digest the group would fetch the report of every peer again and again. In a group whose build has no `servercheck`, the replicator reads the member list at each look and then does nothing.
  - `monitoring.SettingsWithoutModule` is gone; `monitoring.NoMonitoring` carries its values.
- [x] `LoadsStoredState` and the step `Load` between `Connect` and `Start`
  - Deviation: section 3.4 says that nobody calls another module in `Connect`. Built is a narrower rule: a module asks another one there for nothing but a part that its `Build` has made. Modules do this today (`Group()` of `cluster`; `Numbers()`, `Requests()` and `Settings()` of `monitoring`), and section 3.5 hands out the stages in `Connect` too.
  - `Load` has no order among the modules. It may call a module found in `Connect`, but must expect that the other one has not loaded yet. The first error ends the step, as in `Build`.
  - A service of a refused config never comes to `Stop`. What it opens in `Load` it closes through `SchildCore.AtConfigEnd`.
  - No feature uses `Load` yet. Left for the step that touches each feature:
    - `accesslock`, `agentapi`, `allowlist`, `behaviour`, `crawlers`, `humancheck`, `monitoring`, `servercheck` and `waf` still read stored state in `Build`. A temporary note at `Build` in `core/modules` says so. Some also write there: `accesslock` rewrites old maintenance entries, `humancheck` stores new keys, `servercheck` creates its tables.
    - `monitoring` needs care: the core, `agentapi`, `dashboard` and `integrationapi` take `Numbers()` or `Requests()` before `Load`. Either `Build` makes these parts and `Load` fills them, or the callers keep the module and ask later.
    - `StatePool.TakeOrLoad` still serves the features that read the database in `Build`. It may become unnecessary when they have a `Load`.
  - `geo` opens its database files in `Build`. They are files named in the settings, not stored state, so this is not counted above.
- [x] `StartSlot` and `StopSlot`; `stopOthers`, `stopListeners`, `stopMonitoring` and `listens` go, and the core no longer imports `monitoring` for the order
  - The enums are the ones of section 3.11, with no entry more. `cluster` and `monitoring` take the slots of their names, `export` takes the listeners, every other feature takes `Features`. The modules of one slot may not rely on an order among them.
  - The core refuses every value that is no slot, not only the zero value. Such a module would never start or never stop, and nothing would say so.
  - The order of the start changes, as the enum wants it. Until now all modules started in the order of their IDs; now `cluster`, `monitoring` and `export` start before the features.
  - The node of the group starts, stops and closes with its module. `Start`, `Stop` and `Close` are gone from `cluster.Group`. Two things differ at the end of the gateway:
    - `cluster.db` closes before the monitoring stops, not after it. By then the features and the loops of the core and the jobs have ended.
    - The module waits for its own loops after the core has waited for all loops. A loop of the group that hangs can make the end up to 5 seconds longer.
  - The context with which the node asks other nodes ends together with its loops, so the end of the gateway does not wait for the answer of another node.
  - The storage, the audit log and the events are no modules yet. The core starts and stops them itself where their slot stands, and temporary notes in `slots.go` and `gateway/ARCHITECTURE.md` say so.
  - All background loops of the core end at the slot of the events. The jobs start right after the slot of the cluster and end with these loops. The later module `jobs` has to stop before `StopSlotCluster` too.
  - A reload stays as it was (3.13, question 1): the new modules start, then the old ones stop in the order of the slots, but the listeners last and in the background. `EndCalls` does not run. Read in the code, not tried: calls that the old servers still answer may go on for up to 10 seconds, and a gateway that ends within that time does not wait for them, so the audit entry of such a call could be lost. This is still open.
  - Left for the step that takes the rest of `cluster` out of the core: the join, `Open`, `Leave`, and `InService` and `Leaving`. The core still calls them.
  - `internal/core` still imports `monitoring` for its numbers, its requests and its storage bounds. The list of exceptions of AC-1 did not get shorter.
- [x] `PausesChangesDuringReload` in place of `LocksWebsites.HoldLocks`
  - The contract says more than section 3.11: `PauseChanges` also waits for the end of another pause. A dynamic route that is set while a reload runs needs this, to start from the config that the reload puts in force. It relied on `HoldLocks` for the same.
  - `PauseChanges` is also called outside a reload. Loading the dynamic routes pauses while it reads the running Caddyfile, resumes, and pauses again for the check and the swap. This is as before.
  - A reload resumes the services that it paused, not the ones that run after the swap, and it does so exactly once.
  - The changes also resume after a panic in a check. Before, the locks would have stayed held until a restart.
  - The rule stands in `gateway/ARCHITECTURE.md` only. `gateway/CODING_GUIDELINES.md` does not name it, because only `accesslock` needs it today.
  - Read in the code, not tried: in a build without `accesslock` no service pauses, so a dynamic route that is set during a reload does not wait for it. If the config changed in between, the check on `Caddyfile.Replaces` should refuse the load of the route. It was the same with `HoldLocks`.
  - Left for a later step: the comparison of the locked websites is still in the core (`LocksWebsites.LockedWebsites`). It becomes a check on the factory of `accesslock`.

**Out of the core**

- [x] `feature/storage`; the core opens no database; an open for reading before `Build`
  - The module is `schild.storage`. It opens and upgrades `schild.db` in its `Build`, deletes old data and watches the space on the disk. The open database lies in the `state_pool`, so a reload opens nothing again. It closes at `StopSlotStorage` with the last config, or when a config is refused that never started.
  - `storage.Storage` has `Database()` and `SizeCapUnreachable()`. There is no value for "not there", because every user requires the storage.
  - AC-3 is tested for the storage too: `caddyplugin/without_storage` is a build with the hot path and without the storage, and the error names `schild.hot_path` and `storage.Storage`. The core looks for the storage after the `Connect` of the modules, so that the error names the module that needs it.
  - `caddyplugin` without the package `standard` needs two modules now, `schild.hot_path` and `schild.storage`. The user docs, the changelog and `FEAT-01` say so.
  - The point left open at `LoadsStoredState` is settled: the nine features listed there read their stored state in `Load`, and a reload reads nothing again. `dashboard`, `integrationapi`, `cluster`, `jobs` and `hot_path` only take the database in `Connect`. `SchildCore.Store` is gone.
  - A changed setting of `behaviour` or `waf` that a reload refuses is now refused in `Load` instead of `Build`, with the same words.
  - The rules are compiled in `Load`. By then the counters are known, so the first swap of the rules is counted directly and not afterwards, as the note at `feature/metrics` says. The exchange of the hub rules is made in `Build`, because `cluster` takes it in `Connect`, and gets the rules and the storage in `Load`.
  - Monitoring opens the ring of single requests in `Build` without the bound of the retention, and `Load` sets it. The retention that people chose is known only then, and opening the ring must not delete what it still keeps.
  - `storage.OpenForReading` reads a data directory before any `Build` and changes no file. Only the preflight uses it so far.
  - `StatePool.TakeOrLoad` stays, for a state that can fail to be made. The storage and the hot path use it. The key of a `StatePool` is the new `modules.GatewayIdentity` (`SchildCore.Gateway`), because the store is now a state of a pool itself.
  - The clean-up and the check of the disk budget are loops of the module. They start at `StartSlotStorage`, before the other modules, and end with the last config. The end waits up to 5 seconds for a clean-up that runs, and then closes the database without it.
  - `TestClusterNamesNoFeature` allows the storage. Every build has it and it shares nothing itself; `cluster` reads and writes the shared rows in it.
  - Deviation: the core still keeps the store in `Gateway.Store`. `useStorage` sets it once, between `Connect` and `Load`. It serves the events, the audit log, the incidents and summaries, the rule exceptions and released clients, the setup code, the settings of the retention that people changed, and what the group shares through the core.
  - Deviation: the lists of exceptions got longer. The storage counts as a feature now, so `coreStillImports` names it for ten packages of the core, and `hotPathStillImports` names it for the rows of the incidents. The code imported the same packages before, under `internal/core`.
  - Deviation: the contract of a feature may import `storage/store` for now, and `core/start_checks` may import `storage/diskbudget`.
  - Left for later steps:
    - `Gateway.Store` and `useStorage` shrink with `events`, `audit_log` and the incidents.
    - The tables of all features still lay in `feature/storage/store`. Those with one owner have gone to it since; see the next bullets.
    - The commands of the host still open the database with `store.Open`: `schild status`, `audit`, `rules`, `cluster` and `dashboard`. `schild status` creates a missing database that way, as before.
    - `start_checks` computes the disk budget itself, until the preflight asks the storage for it.
  - The whole suite ran at the end, see the state of the tests. The group takes the store in `Connect` now. The test lab did not run. Not tried: the upgrade of a `schild.db` of an older release with a real `schild run`, the end of a gateway under load, a reload of the binary, a group of real gateways, and `schild preflight` next to a running gateway in a container or on a read-only mount. The rules are compiled and the audit log is opened later than before, so a test that reads the order of the log lines at the start is worth a look.
  - The tables of one feature lie with it: users and sessions with `dashboard`, the kept blocks with `behaviour`, the decisions about rules with `waf`, the hourly summaries with `events`. The feature describes them in `for_storage` as plain data (`storage/table_definitions.TablesOfFeature`), and its queries lie in its `impl`. The schema of a new `schild.db` has not changed.
  - `storage/store` keeps the opening, the transaction, the order of the upgrades, the clean-up and the disk budget. It has one list of the tables of all features, in every build, because `schild.db` has one version. A migration that belongs to a feature is a constant of that feature, and `migrate.go` says when it runs. (Since 2026-12-26 each feature registers its tables with a version of their own, see RFC-0153, section 3.)
  - The date of the first start is in `schild.db` too (`InstalledAt`). The storage notes it when it opens the database.
  - Deviation: these tables stay in the storage, because several modules read or write them: the allowlist, the tokens and calls of agents, the log of config changes, the released clients, `kv` and `cluster_outbox`.
  - Deviation: the clean-up by age and by the size limit stays in the storage for all tables, also for the hourly summaries. It works over all of them in one transaction.
  - Deviation: the settings of the retention stay in the core. Their base values come from `schild.yaml`, and `Config()` contains them.
  - The whole suite ran at the end, see the state of the tests. The upgrade of a real older `schild.db` in a group was not tried.
- [x] `feature/jobs`, `feature/metrics`; `Loop`, `Listen` and `StopServer`, `ratelog` in `lib`
  - The modules are `schild.jobs` and `schild.metrics`. In `lib` lie `background_loops`, `own_listener` (`Listen`, `StopServer`) and `ratelog`. `Loop`, `Listen` and `Metrics` are gone from `SchildCore`. `SchildCore.NoListeners` is new: with it a gateway in a test opens no port.
  - Deviation: nobody looks up `schild.jobs`. A module offers its jobs (`jobs.HasGroupJobs`), and `schild.jobs` collects them in `Connect`. A build without it does no such work: the keys of `humancheck` then change only when a single gateway starts, and never in a group.
  - The group says in its own contract what it gives for a job: `cluster.HasJobsOfGroup`, with the notes and the lead. `schild.jobs` asks for it, with `cluster.NoJobsOfGroup` as the value for "not there". `Group.Jobs` is gone. So `cluster` still names no feature, and `TestClusterNamesNoFeature` stays as it is.
  - The jobs start after the node of the group. They end in `StopSlotFeatures`, so before the last events are written and before the node ends. Their loops outlive a reload: a run is neither broken off nor started twice.
  - Every module now holds its background loops itself and ends them in its `Stop`. The loops therefore end in the slot of their module: those of `cluster` and `monitoring` later than before, those of the features a little earlier. The loops of the core still end at the slot of the events.
  - The last `Stop` waits up to 5 seconds for a job that runs, and up to 5 seconds for a load of the dynamic routes. Such a load may outlive the config that began it.
  - The list of open listeners in `own_listener` belongs to the process and not to a gateway, because a port does. The check that no two listeners of a config have the same address stays in the core.
  - Deviation: `listen.metrics` stays with the core, because `/healthz` and `/readyz` are on it too. `schild.metrics` gives only the handler of `/metrics`. A build without the module answers `/metrics` with 404 and keeps the other two.
  - Deviation: the core still imports `feature/metrics`, in `internal/core`, `core/gate` and `core/eventlog`. It hands the counters to the gate and to the event log. The list of exceptions of AC-1 got longer by these three.
  - `metrics.NoMetrics` gives counters that nobody reads, so no caller checks for nil. A state that outlives a reload takes the counters once, from its first config. The first rules of `waf` are in force before `Connect`; that swap is counted afterwards.
  - Left for later steps:
    - `Gateway.Metrics` and the three imports go when `events` and `hot_path` are modules.
    - `schild.jobs` keeps the notes of a single gateway through `SchildCore.Store`, until the storage is a module.
    - `geo` and `servercheck` each still have their own code for a background task that crashes. They never used `SchildCore.Loop`.
  - The whole suite ran at the end, see the state of the tests. The test lab did not run. Not tried: how a real group ends, now that its loops stop after the listeners, and the end of a gateway while a job or a load of the dynamic routes runs.
- [x] `feature/events`, with its queue in the `state_pool`
  - The module is `schild.events`. The queue of the events, the queue of the incidents and their loops lie in the `state_pool`, so they outlive a reload. A build without the module writes nothing down, and a blocked request still gets a number on its page (`events.NoEventLog`).
  - The incidents belong to the module too: their numbers, their queue and their writer. The hot path only says which requests belong together. So it needs no storage any more and stops with the features. `HotPath.QueueIncident` and `HotPath.FlushIncidents` are gone.
  - A module that wants every event registers in `Connect` (`events.HasObservers`). `EventLogObserver` left `core/modules`, and `SchildCore.Events` is gone.
  - The event log takes its name from `cluster.HasGroup` in the `Connect` of the first config. `ForCluster.NameGateway` is gone.
  - It ends in `StopSlotEvents`, before the background loops of the core end.
  - The queries of the events and incidents are the package `feature/events/stored_events`. Its functions take the store, because the APIs, the group and the blocks read events too. The hot path may not import it.
  - A feature runs its own queries on `Store.Querier(ctx)`, which is the transaction of the context. Every write of `stored_events` goes through `Store.InTx`. A nested call joins the outer transaction and has no savepoint of its own.
  - Deviation: the tables are defined in `feature/events/for_storage`, and `storage/store` puts them into `schild.db`, because the file has one version and one list of migrations. `arch_test.go` allows `storage/store` exactly this import (`definesTables`). `for_storage` stays a folder, because `storage/store` imports it.
  - Deviation: the clean-up of these tables (retention, size limit, shortening of addresses) stays in the storage, as section 3.3 says. The table of the lifts that wait for the group (`cluster_outbox`) stays in `storage/store` too.
  - `Gateway.Events` stayed in the core as an interface for a while. It is gone since the rule exceptions belong to `waf`.
  - Deviation: the hot path still builds the event of a request. Section 3.8 moves this to `events`; it comes with the listeners at the end.
  - Deviation: `cluster` still exchanges the events and incidents itself, so `TestClusterNamesNoFeature` allows `events`.
  - Left for later steps:
    - The exchange of the events and incidents moves to `events`, and `cluster` names it no more.
    - The clean-up of the tables and the table of the waiting lifts move to their owners, if this RFC is to go that far.
  - The whole suite ran at the end, see the state of the tests. The tests of the size limit that the short mode skips did not run on the last state. Not tried: the exchange of events between gateways of different builds, and a stop under load. The write of an event now also holds the lock of the waiting lifts; whether it waits longer under load was not measured.
- [x] `feature/audit_log`, not required; the core's entry `config.apply` through an interface in `core/modules`; the three entries of host commands with `dashboard` and `cluster`
  - The module is `schild.audit_log`. `audit.db` stays open through a reload and closes in `StopSlotAuditLog`. `SchildCore.Audit` is gone: a service finds the log in `Connect`. In a build without the module a change is made without an entry (`audit_log.NoAuditLog`).
  - The core tells the module that implements `modules.RecordsAppliedConfig` which config came into force. It gives the settings as JSON; the audit log makes the names of the settings and the digests from them. When the entry cannot be written, the core logs it and the config runs. That log line no longer starts with `audit log:`.
  - The commands of the host write their entries through a second contract package, `feature/audit_log/outbox`, because the gateway may be stopped then. `core/command_line` names no feature any more.
  - `cluster.drain` is written by `cluster`. The two entries of the dashboard moved with `dashboard_access` before.
  - The audit log takes its name from `cluster.HasGroup`, as the event log does.
  - Changed: the modules load in the order of their `StartSlot`, so `audit.db` is open before another module loads. This replaces the note at `LoadsStoredState` that `Load` has no order. Within one slot there is still none.
  - `AuditLog.Once` is new. It writes an entry one time per key, in place of the marks that the retention and `cluster` kept themselves. A database error while the end of a token is recorded is logged now; before, nothing said so.
  - `cluster` asks for `audit_log.SharesEntries`. In a build without the audit log it answers another gateway like one that does not know this kind of entry.
  - Deviation: the tables are defined in `feature/audit_log/for_storage`, for the same reason as those of the events. The queries lie in `feature/audit_log/outbox`.
  - Deviation: `Gateway.Audit` stays in the core as an interface, marked as temporary, until the rule exceptions and the settings of the retention are modules.
  - Deviation: `cluster` still exchanges the entries itself, so `TestClusterNamesNoFeature` allows `audit_log`.
  - The tests of the changed settings of the retention are in the package `retention_test` now, because the outbox reads `schild.yaml` through `core/caddy_config`, which imports the retention. One of them reads the entry from the outbox and still checks for exactly one.
  - Left for later steps:
    - The exchange of the entries moves to `audit_log`, and `cluster` names it no more.
    - In a build without `schild.audit_log`, the entries of host commands stay in the outbox.
    - A change of the settings of a module in Caddy's JSON leaves no `config.apply` entry.
  - The whole suite ran at the end, see the state of the tests. The test lab, `pnpm check` and the build of the website did not run. Not tried: the drain of a real group, and the exchange of entries between gateways of different builds.
- [x] `feature/preflight`, each check with its owner in `for_preflight`; `core/start_checks` goes
  - `feature/preflight` holds `schild preflight` and the checks of `schild run`, and names no module. `for_preflight` exists in `dashboard` (certificate, address), `geo` (database, token), `behaviour` and `waf` (changed settings) and `storage` (changed retention, space on the disk). Lines and exit codes of the commands are as before.
  - Deviation: section 3.5 says that the service hands out a `for_` folder in `Connect`. Here the factory hands out the checks (`preflight.HasPreflightChecks`), because no service exists before a start. The value for "not there" is the empty `preflight.Checks`, not a named `No…` value.
  - `preflight.Checks` has one function for each place in the output (`Keys`, `StoredSettings`, `Host`, `Addresses`, `DiskSpace`), so the lines keep their order. Each function gets the path of the config and reads the settings of its module there.
  - Deviation: section 3.9 gives the findings about log rotation and the DNS token to their owners through `preflight`. They stay in `core/caddy_config`, because they are read from the adapted Caddyfile, and a start and a reload say them too.
  - The checks that belong to no module lie with their owner in the core. The modules and the Caddyfile are checked in `core/caddy_config`, and `schild ingress validate` is `core/caddy_config/ingress_command`.
  - `feature/preflight` is a contract only: what a module checks before a start. The command and the checks of `schild run` lie in `cmd/schild/internal/preflight`, because a Caddy with the plugin has neither: `schild run` checks before Caddy starts and takes the lock after it.
  - The points that `feature/storage` left open about the disk budget and `core/start_checks` are settled: the storage brings this check itself.
  - Left for a later step: `schild ingress validate` still has its note of RFC-0153 that it goes.
  - The whole suite ran at the end, see the state of the tests. `schild run` with a refused config was not tried in a container or as a systemd unit. The lines and exit codes were compared with the binary of before on one machine only.
- [x] `core/stats` dissolves into `hot_path` and `waf`
  - The hot path counts the requests in `impl/request_counters` and gives the numbers in `HotPath.RequestCounts`. `waf` counts the hits per rule and the time of an inspection. The dashboard, the agent API and the monitoring ask these two.
  - What `waf` says about its inspections is the interface `waf.Inspections`: the evaluation slots and the inspection time. The value for "not there" is `waf.NoInspections`. `ForMonitoring`, `ForAgentAPI.EvalLimits`, `ForWAF.Hits`, `ForHotPath.Counters` and `ForHotPath.Released`, and the counters in `ForDashboard` are gone.
  - `waf` counts in a `FinishedStage` and not in `Inspect`. A request that Caddy rewrites is inspected more than once and still counts once, as before.
  - Changed: a build without `waf` has no evaluation slots. The agent API and the monitoring show 1 there, the least value they allow. Before, they showed the limits of slots that nobody used.
  - The message that was kept for each rule is gone, because nobody read it.
  - Left for a later step: the hourly summary still goes through `modules.ForHotPath`.
  - The whole suite ran at the end, see the state of the tests. The rule lists and the overview of the dashboard after several reloads are worth a look, because their counters have new owners.
- [x] `status_command` as a module of its own; `dashboard_access` to `feature/dashboard`
  - Deviation: section 3.10 gives `feature/status_command` one command. It has two, `schild status` and `schild health`, because both ask a running gateway over its listeners. It is a feature with commands only, imported by `cmd/schild`, as `preflight` is.
  - `dashboard_access` lies in `feature/dashboard/internal`. The module `schild.dashboard` now holds the setup code, answers `schild dashboard setup-code` and `reset-password` in the running gateway, and writes the lines about the first start to the log. The code is made in `Load` of the first config and outlives a reload.
  - Deviation: a build without the dashboard answers these two operations with "unknown operation"; before, the core answered them. Such a build has no `schild dashboard` command either. The assertions about them in `TestGatewayWithoutTheDashboard` are now in `TestSetupCodeForTheHost`, with a dashboard that is switched off, and the old test checks the refusal.
  - The dashboard shares the tables `users` and `sessions` through `for_cluster` and ends the setup code when logins arrive from the group. The core still lists both tables too, so that a build without the dashboard shares them all the same.
  - The factory of the dashboard says where it listens by a config file (`dashboard.ReadsListener`). This takes the place of `core.DashboardListenerInFile`.
  - The whole suite ran at the end, see the state of the tests. The line `FIRST START` and the line after a reset now come from the start of the dashboard module, once per gateway. No unit test reads them or checks that a reload does not repeat them, so the scripts of the test lab that look for `setup_code` in the log are worth a run. That logins from another gateway end the setup code was not tried with a group of real gateways.
- [x] `SchildCore` without `Store`, `Audit`, `Events`, `Sites`, `Metrics`, `Loop`, `Listen` and the `For…` structs
  - All names of this step are gone from `SchildCore`, and `core/modules/for_now.go` with them. What the notes above left open for `Gateway.Store`, `Gateway.Audit`, `modules.ForHotPath` and `modules.ForCluster` is settled.
  - What moved to its owner:
    - `hot_path` says who the client of a request is, which proxies are trusted too broadly and which addresses are the gateway's own (`ClientOf`, `ProxiesTooBroad`, `GatewayAddresses`). `dashboard`, `agentapi` and `cluster` find it in `Connect`.
    - `events` counts the requests of each hour, at the end of every request (`impl/for_hot_path.go`). The counts lie in the `state_pool`. A build without `schild.events` counts no hours.
    - `waf` has the exceptions from rules (`waf/impl/rule_exceptions`). The APIs find them as `ruleset.RuleExceptions`, with `ruleset.NoRuleExceptions` as the value for "not there".
    - `waf` tries again to build the rules of the group that did not build. This runs in an exchange of the group that looks every second, and no longer in each round of the sync.
    - `schild.released_clients` is a new module for the clients that an operator released. `waf`, `behaviour`, `agentapi` and `dashboard` find it in `Connect`, and it shares its table with the group itself. `behaviour` names the one method it needs in an interface of its own, because a contract names no other feature.
    - `storage` keeps the settings of the retention that people changed (`ChangeRetention`) and the log of config changes (`RecordSettings`). It finds `waf` and `behaviour` to compute the sum in that log, and the sum is the same as before.
    - `cluster` erases a client in the group itself and tells every module that holds something else of the client (`cluster.ForgetsErasedClients`). It also knows itself which settings of an earlier build it leaves alone.
  - A module that changes settings of `schild.yaml` is a `modules.ChangesSettings`. The core lays the changes over the file, and `SchildCore.UpdateSettings` puts a new change in force under the lock of the reload.
  - `SchildCore` got three plain fields: `SchildYAML` (the text of the file as loaded), `CaddyStorage` and `EndProcess`.
  - What a build without a module still has to do for its group is asked through `cluster.SharesForAbsentModules`, which `storage` answers. In a build without `waf`, `storage` also answers whether the group switched the rules on (`hot_path.HasRulesSwitch`). When no module answers this, no request passes uninspected. (Superseded on 2026-12-26: `SharesForAbsentModules` is gone, and a build without `waf` does not follow the rules of its group. See RFC-0153, section 3.)
  - Changed: the config version of the agent API follows a reload of `schild.yaml`, as its contract says ("as loaded"). Before, it changed only at a start and with the next change of `rules.d`. `specs/features/agent-api.md` says so.
  - Changed: the first entry of the log of config changes is written when the modules start. A gateway whose start is refused before that leaves no entry.
  - Changed: when the released clients cannot be read at the start, this is logged and tried again. It does not refuse the config.
  - Deviation: a build without `schild.waf` still shares the exceptions of its group. `storage` names these shared values for that. Such a build takes over the list of exceptions of 0.1.0-alpha.15 only at a start with the module. It answers a new exception with "this rule does not run" and does not check the website first.
  - Deviation: a build without `schild.behaviour` shows no kept blocks in the charts of the dashboard.
  - Deviation: the list `notHotPath` in `arch_test.go` got longer by `behaviour/impl/stored_blocks` and `waf/impl/rule_exceptions`. Both store what a person or an agent changes, and no request goes through them.
  - The whole suite ran at the end, see the state of the tests. Not tried: a group of gateways of different versions that shares exceptions, the new attempt at the rules of the group with real gateways, a `SIGHUP` with a changed `rules.d`, and a reload while requests run.

**The hot path**

- [x] `feature/hot_path` with today's gate inside (a move): `gate`, `limits/connlimit`, `limits/waitpage`, `memlimit`, the handler, the wrapper around the connections, `reload_socket`
  - The module is `schild.hot_path`. `impl/gate` is the old gate, `impl/admission` holds `connlimit`, `waitpage` and `memlimit`, and the handler, the directive and the wrapper around the connections lie in `caddymodule`. What a request gets as an answer is as before.
  - The core finds the module with `modules.FindRequired`, the first caller of it outside the tests. The half of AC-3 about the hot path is tested through the core, the adapter and Caddy. The half about the storage comes with `feature/storage`.
  - Deviation: without the package Caddy fails before `FindRequired` and says only that it does not know the handler `schild`. The adapter therefore looks for this handler first and names `schild.hot_path`.
  - A build of the core alone now has one module instead of none, because no config loads without the hot path. `TestCoreHasNoModules` expects exactly this one.
  - What outlives a reload is `impl.HotPathState`: the gate, the open connections and the memory limit. `HotPathService` holds what belongs to one config, which is the features that the gate asks. The core calls `TakeOver` when the config comes into force. The handlers of a config are bound to the service of the same config.
  - `InService` and `Leaving` of the group are set at the first `TakeOver`, before the node of the group opens, and no longer when the loops start. Nobody asks in between.
  - The module holds its three loops itself: the queue of the incidents, the size of the temporary bodies and the memory. They begin with the first config that starts and end with the last one, in `StopSlotEvents`. A feature that stops may still queue an incident, so the slot of the features is too early.
  - The counters come from `schild.metrics`, found in `Connect`. The gate takes them once, from its first config. The core no longer hands them out.
  - Deviation: the core hands the hot path a temporary `modules.ForHotPath` with the resolver of the client address, the switch of the rules in a build without `waf`, the counts, the released clients and the hourly summary. They have no module of their own yet.
  - Deviation: `HotPath` has `QueueIncident` and `FlushIncidents` until a module holds the incidents.
  - The gate still compares a missing feature with `nil`, as the notes on `modules.FindOrAbsent` allow. The stages replace this.
  - The core no longer imports `crawlers`, `geo` and `humancheck`. The new list `hotPathStillImports` names the ten features whose contracts the hot path imports. It may only get shorter. In the list of the core, `hot_path` is new, for `internal/core`, `core/caddymodule`, `core/caddy_config` and `core/gateway_of_config`.
  - Shared packages that this RFC does not name: `core/gateway_of_config` (how a Caddy module finds the gateway of its config; the core and the hot path would import each other without it), `core/released_clients`, `lib/body_temp`, and `apptest/embedded_caddy` for tests.
  - `askedInARequest` in `feature_shape_test.go` got longer: `GeoInfo`, `Guard`, `GuardAnswer` and `GuardRequest` are asked by features only, but more than one contract names them. The stages end this.
  - `core/caddymodule` still puts the wrapper into every server of a config and still has `BuildConfig` for `upstream.url`.
  - Left for later steps:
    - `gate` is still one package. The split into `request_path`, `attribution`, `admission` and `recheck` of section 3.1 is not done.
    - The evaluation slots move to `waf` with the inspection. `HotPath.EvaluationSlots` then goes.
  - The whole suite ran at the end, see the state of the tests. The tests of the listening socket and of a reload with a slow server run on Linux only and were skipped; for Linux the code was only checked with `go vet`, and before this step was put on top of `core/caddy_config`, `schild.jobs` and `schild.metrics`. The test lab, the benchmarks of the gate, a built binary or image and `pnpm check` did not run either.
- [x] The contract: `RequestFacts`, the stages and their values for "not there", `FinishedRequest`
  - The contract is in place and nothing calls it yet: no feature brings a stage, and the hot path fills no `FinishedRequest`. The signatures follow what the gate does today.
  - All stages that can answer return the same `StageResult`: the request goes on, was answered, or would have been blocked. `Sources` in it is a list, because `crawlers` and the rules can name several.
  - The stages: `GeoStage` and `AllowlistStage` have `Lookup`; `AccessLockStage`, `BlockedAddressesStage` and `CrawlerStage` have `Answer`; `HumanCheckStage` also has `AnswerEndpoint` for its own endpoints. `BehaviourStage.Answer` gives back a `WatchedRequest` too, which is asked again after the inspection and at the end. `GroupStage` has `InService` and `Leaving`.
  - Deviation: `Inspect` takes an `InspectRequest` instead of the bare facts. It also carries `BodyGone`, which is called when the body needs no room any more, because the temporary files can outlive the call after a timeout.
  - An `Inspection` is never nil, also with an error, and is always closed. Its time is recorded also when the rules came to no result. Why an inspection failed is a typed error, `BodyReadError` or `EvaluationError`.
  - The inspection returns findings. The hot path decides on them with `decide.Decide`, as today.
  - `NoInspectStage` returns an error instead of no findings, so that an error in the wiring lets no request pass.
  - Deviation: findings and time of the inspection are `WAFFindings` and `WAFDuration`, not `Findings` and `Inspecting` as in section 3.8. AC-8 wants the prefix when one feature alone fills a field. `TestFieldsNameTheirFeature` checks it.
  - `RequestFacts` groups the values of a feature in a field with its name (`Geo`, `Allowlist`). `FinishedRequest` has flat fields with the prefix.
  - Deviation: host, path, method and User-Agent are no fields of `FinishedRequest`. It carries the `*http.Request`, because the listeners need more headers than these.
  - `Finished` gets the record by value, so one listener cannot change what the next one sees. `NoFinishedStage` is for a module that is in the build but switched off.
  - The hot path gets no stage for `bots`. `crawlers`, `behaviour` and `humancheck` ask it themselves.
  - The class of a request in the monitoring is no field. A test lists the fields it is made of, and the fields from which every other value of `monitoring.Request` and `events.Request` comes.
  - Left for later steps: `Limits`, `LimitError`, `Precheck`, `HasBody` and `CopyBody` are still in the contract of `waf`. When the hard limits move to the admission, the limits that apply while a body is read (arguments, depth of JSON) need a place in `InspectRequest`.
  - The whole suite ran at the end, see the state of the tests. The stages are covered by unit tests of their own only, because nothing is wired to them.
- [x] `geo/for_hot_path`, `allowlist/for_hot_path` (`Lookup`)
  - The gate keeps what it knows of a request in the `RequestFacts` and asks `GeoStage` and `AllowlistStage` for their part. `Connect` of the hot path finds each stage with `FindOrAbsent` and its `No…Stage`, for these two and for the stages of the next two boxes.
  - `TestBuildWithoutAStage` sends a request through the gate with each stage missing and with all of them missing, and checks the order of the others. `TestStandardBuildHasEveryStage` checks that the standard build hands out all seven.
  - A stage can be fetched before the `Connect` of its feature has run. So it asks for what the feature finds there with every request and copies nothing.
  - The whole suite ran at the end, see the state of the tests.
- [x] `accesslock/for_hot_path`, `crawlers/for_hot_path`, `humancheck/for_hot_path`, `behaviour/for_hot_path` (`Answer`)
  - `modules.Guard`, `GuardRequest`, `GuardAnswer` and `Refusal` are gone. The gate calls the stages by name, in the same order as before.
  - Deviation: the engine that counts for `behaviour` stays in `impl/behaviour_engine` and is reached through `CalledFromHotPath`. In `for_hot_path` lie the reading of the request, the fingerprint of the headers, the login form and the pages.
  - Deviation: the gate fills only the fields of `FinishedRequest` that `behaviour` reads (`Facts`, `Status`, `Duration`, `Forwarded`, `ResponseHeader`, `WAFCountedRules`). The others come with the listeners at the end.
  - Changed: the rest of a request body is read before the page of the browser check is written, as for every other refusal. Before, it was read after the page. Only GET and HEAD get that page.
  - The stage of `accesslock` lies in the state that outlives a reload and is the same for every config. So a reload gives nobody new attempts for a password.
  - `crawlers` asks the bot catalogue its policies were compiled for. `humancheck` looks up a verified bot only for a website that has the check. `behaviour` asks `schild.bots` itself whether a bot is a false one. The gate no longer has the bots.
  - The types `behaviour` judges a request by (`ClientRequest`, `RequestOutcome`, `WebsiteResponse`, `LoginForm`, `RateLimitHit`) lie in its contract. The engine uses them through type aliases.
  - `internal/lib/php_form` is new. It reads a form the way PHP does, for the engine and for `for_hot_path`.
  - With `behaviour` on, a request that passes costs 71 allocations in `BenchmarkGateBehaviour` instead of 70, about 50 bytes more. The time is about the same.
  - Left for later steps: the hot path still imports `cluster`, `metrics`, `monitoring`, `storage` and `waf` (`hotPathStillImports`). `waf` and `monitoring` are still nil in a build without them. What `behaviour` learns at the end of a request becomes a listener.
  - The whole suite ran at the end, see the state of the tests. The page of the browser check for a request with a body is worth a look in the test lab.
- [x] `feature/blocked_addresses` out of `behaviour`, with its stage and its routes of the integration API
  - The module `schild.blocked_addresses` has the stage, the row `website_blocks_v1` of `schild.db`, its share of the group, and `GET`, `POST` and `DELETE` of `/blocks`. The row and the answers are the same as before: a blocked client gets the same 403 page without an incident, and the source is still `website_block:<id>`.
  - `POST /blocks/{incident}/release` stays with `behaviour`, in its own `for_integration_api`, because it ends a block of `behaviour`.
  - The module finds the storage in `Connect` and reads its blocks in `Load`, once per start of the gateway. The gateway also starts when they cannot be read, as before. The blocks in force outlive a reload.
  - Changed: in a build without `schild.blocked_addresses`, `schild.behaviour` or `schild.allowlist`, their operations of the integration API answer the general 404 for an unknown operation, no longer a text of their own. The standard build answers as before.
  - `integrationapi.Endpoint` has `AnyOf` (one of several capabilities is enough). `Call` has `SeeClient` and `FullAddresses`. The type `Client` moved to the top package. The new module needs all of them.
  - `TestOrderOfTheFirstSync` now names `website_blocks_v1` among the values that a build without the module does not share.
  - Left open: `GET /blocks` still lists no automatic blocks. It did not before either.
  - The whole suite ran at the end, see the state of the tests. Worth a look in the test lab: the blocks of a website in a group of real gateways, and a reload while such blocks are in force. The test lab and `pnpm check` did not run; `contracts/` and `contract/` did not change.
- [x] `waf/for_hot_path` (`Inspect`), `called_from_hot_path.go`; the hard limits move to the admission
  - `InspectStage` runs the headers and the body through the rules on the bounded slots, with the time limit, and works out the effect for the website with its exceptions. The hot path keeps the hard limits, the admission, the guard around `r.Body` and the answer for every error. It does not import `waf` any more.
  - Deviation: the hard limits are a package of the contract, `feature/hot_path/hard_limits`, and not a part of `impl/admission`. `waf` reads a body within them and `schild logcheck` uses them too, and neither may import an `impl`.
  - Deviation: `InspectRequest` also carries the hard limits, because the arguments and the depth of a body are checked while `waf` reads it. This settles the point left open at the contract.
  - Deviation: the stage closes `r.Body` when it has read enough. The place of the body in the admission is then free before the rules run on it, as before.
  - Deviation: `Inspection.Duration` contains the wait for a free slot. The contract said that it does not, but the number in the events and the metrics always did. The comment changed, not the number.
  - The evaluation slots, their settings and `SCHILD_WAF_MAX_EVALS` and `SCHILD_WAF_QUEUE_WAIT_MS` belong to `waf`. A wrong value is now refused in `Connect` of `waf`, no longer in `Build` of the hot path. A build without `waf` does not read them.
  - `HotPath` has the new method `MemoryLimit`, because `waf` works out the memory for its slots from the limit that the hot path sets. So `waf` requires the hot path.
  - The stage lies in the state of `waf` that outlives a reload. An inspection that ran out of its time keeps its slot until it has really stopped, also over a reload.
  - A request passes without rules only when no module brings an `InspectStage` and every rule repository is switched off. A build with `waf` that has no rules yet refuses every request.
  - Changed: when Caddy has a request checked more than once, the findings of the checks are put together, no longer the analyses. For groups of hub rules the counted rules can then differ slightly.
  - The key of one client (an IPv4 address or an IPv6 `/64`) is `clientip.ClientKey`, for the hot path and `waf`.
  - Tests that need the rule engine stay with the gate, because a `for_` folder may not import an `impl`, not even in a test.
  - The import test for the packages of the hot path now covers `hot_path/caddymodule` and `reload_socket` too. They had dropped out of it when they moved.
  - Left for later steps:
    - The hot path still imports `metrics`, `monitoring` and `storage` (`hotPathStillImports`).
    - `FinishedRequest` is filled only with what `behaviour` and `waf` read. The other fields come with the events and the monitoring as listeners.
    - `ForWAF` still has the settings, the rule exceptions and the released clients. `ForHotPath` still has the resolver of the client address and the switch of the rules in a build without `waf`.
  - The whole suite ran at the end, see the state of the tests. The test lab did not run. Nothing was built or vetted for Linux. The benchmarks passed once but were not compared with the numbers of before. Worth a look: a reload while an inspection is past its time limit; the slots and their memory in a container with a memory limit; and the log line `waf evaluation slots`, which now comes later at the start.
- [x] The listeners at the end (`Finished`): `monitoring`, `behaviour`, `events`, the counters
  - The listeners are `monitoring`, `events`, `waf` for the hits of its rules, and the counters of the hot path. Each gets the same `FinishedRequest`, and no listener relies on the turn of another one.
  - Deviation: `behaviour` is not in the list of listeners. It learns the end through the `WatchedRequest` that it returned earlier, because it needs its own state of that request. The gate calls it just before the listeners.
  - Deviation: section 3.5 names no file for the hot path. `monitoring` and `events` have `impl/for_hot_path.go` for their listener, because here the hot path defines the interface. The listener of `waf` stays in its folder `for_hot_path` until the box about these folders.
  - The counters of the hot path are a listener inside `impl/request_path`. It is always called and is not looked up in `Connect`.
  - Only `monitoring` knows how it classifies and counts a request. The class, the detection and the like are no fields of `FinishedRequest`; `monitoring` works them out from it.
  - `events` builds the event from the `FinishedRequest`. This settles the deviation noted at `feature/events`. The gate alone decides whether an event is written, and enters it as `Logged`.
  - `events` also draws the number of an incident and decides which blocked requests share one. It keeps the session key with its queue, so both outlive a reload.
  - Deviation: the hot path still imports `events`. The number of an incident stands on the block page, so it is needed before the end. The hot path asks for it with `events.CalledFromHotPath`, and `events.NoEvents` stands for a build without the module. It still imports `metrics` too. `monitoring` and `storage` are gone from `hotPathStillImports`.
  - `TestFinishedRequestHasWhatListenersNeed` is now two tests, one in `monitoring/internal` and one in `events/impl`.
  - Left for later steps: the hourly summary still goes through `modules.ForHotPath`.
- [x] `reqInfo` split into finished request, working state and state of the stages; `emit` in `events`
  - The gate fills one `FinishedRequest` per request. What only the gate needs lies in the private `requestState`. What a stage wants back later is an object of the stage, and the gate does not look into it.
  - The old package `gate` is the tree of section 3.1 now: `request_path`, `attribution`, `admission` and `recheck`.
  - Deviation: the answers to a request that the admission refuses stay in `request_path`, because they need the state of the request. `admission` holds the counts, the guard around a body, the bodies that wait or that no rule reads, and the limits of a refusal. When a request gets the waiting page is decided in `admission/waitpage`.
  - A request refused because of load has no field of its own. It is one with a `LimitCode` and no `Incident`.
  - The open WebSockets are counted in `request_path`. `recheck` sees to it that a request with two `schild` handlers counts as one stream.
  - Tests that looked into the counts of the gate read them through the new `Admission.Counts`. Nothing else calls it.
  - Allocations per request in the benchmarks of the gate are about the same as before.
  - Left for later steps: `ADR-0017` names an old path of a test of the gate.
  - The whole suite ran at the end, see the state of the tests. This holds for both boxes. The test lab and the build of the website did not run. Worth a look: incidents over a reload and with a full queue, incidents and blocks in a group of gateways, the sessions in the events over a reload, and refused bodies under memory pressure through a real Caddy.
- [x] The import tests: the hot path imports no stage, no `for_hot_path` folder imports `impl`, storage or management
  - `TestHotPathImportsNoStage` reads from the code which feature brings which stage. Each stage has exactly one feature, and the hot path imports none of them. It takes the place of `TestHotPathImportsNoFeature`.
  - The list `hotPathStillImports` is gone. `events` and `metrics` are now a lasting part of the rule (`hotPathAsks`): the hot path asks `events` for the number of an incident and increments the counters of `metrics`. It may import their contracts only, and no package below them.
  - A `FinishedStage` does not count as a stage in this test, because it only listens at the end. So `events` may bring one and be asked for a number too.
  - `TestForHotPathImports` refuses an `impl`, everything of the storage (`for_storage` and the stored events too) and every management API in a folder `for_hot_path`, in tests too. It looks at direct imports only. Through `core/modules` and the contract of `audit_log`, these folders still link `storage/store`.
  - AC-4 is tested with `caddyplugin/without_crawlers`, a build that lacks only `schild.crawlers`: a crawler reaches the website, and an attack still gets 403. The test fails when a module joins the standard build and not this one.
  - AC-5 is tested in `caddyplugin/standard` with a real Caddy. The test compares every stage of the connected hot path with its value for "not there", so it covers a new stage without a change.
  - Deviation from AC-5: it holds for the group stage only in a group. In a gateway alone, `schild.cluster` is switched off and hands out `hot_path.NoGroupStage` itself. The tests of the two builds therefore start the first gateway of a group.
  - Deviation: the test of the login form in `behaviour/for_hot_path` used the hash of the engine, which lies in an `impl`. It has a hash of its own now that ignores case and spaces in the same way. Its cases are unchanged.
  - Deviation: AC-2 and section 3.6 describe the next box already, without folders `for_hot_path`. The tests here check the state before it.
  - Left for the next box: it replaces both import tests, `hotPathAsks` and what `gateway/ARCHITECTURE.md` and `gateway/CODING_GUIDELINES.md` say about them. The tests of the two builds can stay.
  - Left for a later step: `mise run //gateway:test:unit` does not run the tests of the package `gateway` itself, so it does not see a broken rule about imports or shape. `go test .` in `gateway/` does.
  - The whole suite ran at the end, see the state of the tests. The test lab and `pnpm check` did not run, and nothing was tried on Linux. `contracts/` and `contract/` did not change. That every other stage is asked, and in which order, is tested with stand-ins only (`TestBuildWithoutAStage`). The tests of the two builds open real ports, the one of the group among them, and are worth a look when they fail under load.
- [x] The `for_hot_path` folders fold into `impl`, and the hot path calls `CalledFromHotPath` directly (section 3.6)
  - Decided on 2026-12-24, after the stages above were built: the stage of `geo` was a wrapper that only changed a type. The boxes above stand as they were built. This step takes the stage interfaces out of `hot_path` again and replaces the import tests of the box before.
  - `geo`, `allowlist`, `accesslock`, `blocked_addresses`, `crawlers`, `humancheck`, `behaviour`, `cluster` and `waf` have one `CalledFromHotPath` each, with `NoGeo`, `NoAllowlist`, `NoAccessLocks`, `NoBlockedAddresses`, `NoCrawlers`, `NoHumanCheck`, `NoBehaviour`, `NoCluster` and `NoWAF`. The top package of `hot_path` keeps the facts, the results, the inspection and the finished request, and the listeners at the end stay an interface of it.
  - `RequestFacts` has a `geo.GeoInfo` and an `allowlist.OwnAddress`. The top package of `hot_path` imports no other feature.
  - Parts that need values only are packages of their own: `accesslock/internal/access_page`, `humancheck/internal/interstitial_page` and `waf/impl/request_inspection`. The last one could not lie in `waf/impl`, because the engine of the rules reads a request the same way.
  - Deviation: three features do not have the bare verb `Answer`. Their methods are `AnswerLockedWebsite`, `AnswerCrawler` and `AnswerBlockedAddress`. All three have the same parameters and the same result, `modules.FindOrAbsent` tells modules apart by their methods, and with one name it would find three.
  - Deviation: `CalledFromHotPath` of `geo` is another name of `geo.Geo` (an alias), because both have the one method `Lookup`. That of `allowlist` is a part of `allowlist.Allowlist`, and `Lookup` takes the place of `Allowed`.
  - Deviation from section 3.5: the listeners of `events`, `monitoring` and `waf` lie in `impl/for_hot_path.go`. Here the hot path defines the interface, as it is with every other file of that kind.
  - `behaviour` asks its engine through an interface inside `impl`, so that its tests can say what the engine answers. The types of a request as the engine judges it lie in `behaviour_engine` now.
  - `TestHotPathImportsContractsOnly` and `TestCalledFromHotPathIsTheOnlyWay` replace `TestHotPathImportsNoStage` and `TestForHotPathImports`. That a request goes through `CalledFromHotPath` only is not tested, as section 3.6 says. `events` and `metrics` are features the hot path asks like the others.
  - AC-5 holds without a group too: `ClusterService` answers itself for a gateway alone. The tests of the two builds set up no group any more.
  - The import tests no longer keep the code of a check away from the storage and the management APIs, because it lies in `impl` (section 3.6). `hotPathPackages` still does for `accesslock/internal/access_page` and `humancheck/internal/interstitial_page`.
  - `WatchedRequest` and `InspectedRequest` stay in the top package of `hot_path`, next to `StageResult` in `answer.go` (was `stages.go`).
  - The three tests of the allocations pass. In the benchmarks of the gate the allocations per request are the same as before. Only `numbers_ring` varied from run to run: 36, 51 and 51 before, 51 each time after.
  - Fixed after the review, on 2026-12-24:
    - The test that each value for "not there" has nothing to say went with the stage interfaces, and six features got none of their own. `geo`, `allowlist`, `accesslock`, `blocked_addresses`, `crawlers` and `humancheck` have one again in `called_from_hot_path_test.go` (`TestNoGeoHasNothingToSay` and the like). The values were right. Each test was seen failing with a value changed by hand.
  - Open: `TestAccessSiteLock` in `request_path` failed once while its temporary folder was removed ("directory not empty"). All later runs passed, and the cause is not known.
  - The whole suite ran at the end, see the state of the tests. The test lab, `pnpm check`, the build of the website and anything on Linux did not run.

**Caddy's config and websites**

- [x] `core/caddy_config`; `ChangesCaddyConfig` and `ChecksCaddyConfig`, change then check
  - `core/operator_caddyfile` is gone. Its code and the matching parts of `core/caddymodule` and `internal/core` are in `core/caddy_config`. The way of a config is the same at a start, at a reload, for a load of the dynamic routes, and in `schild preflight` and `schild ingress validate`, with a Caddyfile and with `upstream.url`. Its `doc.go` lists the steps.
  - No module uses one of the two hooks yet. The rules are still in the core and move to their owners in the next step. Until then `caddy_config` imports `feature/cluster` (marked as temporary).
  - Order: the modules change, then the core checks that no site is without `schild` and hardens the config, then the modules check. So no module can take the protection off a site or open the admin API. `ChangesCaddyConfig` sees the config before the hardening, `ChecksCaddyConfig` sees it after.
  - The hooks run in the order of the module IDs. The command and the gateway each make the config and compare the results, so a change may depend only on the config and the settings of the module.
  - Section 3.9 says that `running` is nil at a start. It is also nil wherever a config is checked on its own, such as in the process of a command. At a reload a module is therefore asked twice, once with nil and once with the running config.
  - An error of a hook names the module. The refusals of all checks are shown together. The gateway logs the warnings of the checks at a reload.
  - A config whose sites the operator wrote as JSON for a Caddy of his own does not go through the hooks. The rules of the core did not cover it before either.
  - `schild ingress validate` is stricter: it loads all modules with their settings and goes the whole way. It also refuses broken settings of a module and a Caddyfile whose websites cannot be read, as a start does. `schild init`, when it takes over a Caddy, checks with the default settings of the modules.
  - In `core/modules`, `HasCaddyfile` is now `AddsSiteBlocks` and `ChangesCaddyfile` is now `LoadsSiteBlocks`.
  - Deviation: the way is not completely in `caddy_config`. The site of `upstream.url` (`BuildConfig`) and the wrapper around the connections in every server stay in `core/caddymodule`, because they move together with the handler. `core/caddymodule/for_caddy_config.go` hands out what `caddy_config` needs of them. Some tests stay there for the same reason.
  - Left for later steps:
    - `BuildConfig` and the wrapper go to `caddy_config` or to `hot_path`.
    - Only one module per build may add site blocks, as before. The step of the dynamic routes changes this.
    - With `upstream.url`, a server that a module adds in `ChangeCaddyConfig` does not get the wrapper around the connections. No module adds one today.
  - The whole suite ran at the end, see the state of the tests. The hooks were tried with test modules in one process only, not with `schild run` and `schild reload` as separate processes. A reload in a group of real gateways was not tried; the rules for the shared storage and the end of a gateway now run before the check of the sites, not after it. The changed path of the fuzz test in the CI workflow, the build of the website and the test lab did not run either.
- [x] The rules with their owners in `for_caddy_config`: `hot_path`, `cluster`, `accesslock`
  - `hot_path` refuses a backend without `schild`, puts the wrapper around the connections into every server, turns 0-RTT off and hides `Server` and `Via`. `cluster` sets the shared storage of the certificates, the keys of the TLS session tickets and the grace period, and refuses an open PROXY protocol. `accesslock` refuses a reload that changes how a locked website is served.
  - `core/caddy_config` and `core/caddymodule` import no feature any more. The core keeps the admin API, the refusal of `acme_server`, the root of the storage, the check of the addresses, and the name of the website in every handler `schild`.
  - Deviation: `ChangeCaddyConfig` and `CheckCaddyConfig` get one more value than in section 3.9, `modules.CaddyConfigFor`. It has the settings of `schild.yaml`, the data directory, and the websites of the next and of the running config. The rules need them, and they are not in the JSON.
  - Deviation: `modules.ChecksUnknownSites` is a new hook, asked at a reload only. A Caddy built with the plugin can load sites that schild does not know, and the two other hooks are not asked for them. Such a reload has to stay refused while a website is locked.
  - `accesslock` reads the locks from `schild.db`, opened for reading. It converts old maintenance entries in memory and writes nothing. Locks that cannot be read refuse the reload. A missing database or row means that nothing is locked. `modules.LocksWebsites` is gone.
  - Changed: the errors of these rules start with the module (`module schild.hot_path: ...`) instead of `caddyfile:` or `ingress:`. The lines in the report of a Caddyfile have no module name, as before.
  - Changed: `hot_path` makes its changes together with the other modules, no longer after all of them. So it also refuses a config in which another module added a server without the wrapper, took the wrapper or the first route away, or allowed 0-RTT.
  - Changed: the server for `upstream.url` says `allow_0rtt` false too. It speaks HTTP/1 only, so no answer changes.
  - Changed: the check of the locks runs with those of the other modules, before the check for a moved storage of the certificates.
  - The checks of the modules also run when the websites cannot be read from the Caddyfile. So the line about a site without `schild` still comes first.
  - The report of a Caddyfile lists the sites as the operator wrote them, read before a module changes the config. The rule itself checks the result.
  - The new package `core/caddy_config/site_routes` reads which backends a site reaches. The core and `hot_path` both use it.
  - `hot_path` gives its warnings only where no config runs, so a reload logs no more than before.
  - The core recognises a storage that a module put around its own folder by the root, not by the name `schild_cluster`.
  - Tests that prepared a Caddyfile with a function that is gone now go through `CheckCaddyfile` with the module in the config.
  - Left for later steps:
    - `BuildConfig`, the config for `upstream.url`, stays in `core/caddymodule`.
    - The part of AC-9 about `schild off` comes with the websites from the site blocks. Until then `hot_path` reads `ingress.unprotected_sites`.
    - The grace period is still set in a group only.
    - Section 3.9 does not describe `CaddyConfigFor` and `ChecksUnknownSites` yet.
  - The whole suite ran at the end, see the state of the tests. `schild run`, `schild reload` and `schild ingress validate` were not tried as separate processes, nor a real group with shared certificates and a load balancer that sends PROXY headers. No test reads the locks from `schild.db` while the gateway writes to it under load. The test lab did not run either.
- [x] Websites from the site blocks: a website is its name, `schild off`, `schild { name … }`; `core/sites` and `config_file` go; `ingress.unprotected_sites` leaves the schema
  - The name of a website is the first host of its site block, or the one in `schild { name … }`. It has lower-case letters, digits, hyphens and dots; `default` is reserved.
  - Blocks with the same name are one website. Blocks without a name that share a host are joined. Refused are: two names in one block, a name in one `schild` of a block and none in another, and a name in a named route.
  - `schild off` holds for a whole site block with its `handle_errors`. With a matcher, in a part of the block or next to `schild` it is refused. This settles the part of AC-9 that the step before left open.
  - `ingress.unprotected_sites` is an unknown key now, and a `schild.yaml` that has it is refused. The numbers of the retired vectors stay unused.
  - Deviation: the app `schild` does not walk the routes that Caddy has built, as step 4 of section 3.9 says. The core writes the website into the JSON of every `schild` handler before the modules check the config (section 3.13, question 10), so that the checks see it.
  - Deviation: `schild` without a name in a block without a host still goes by the `Host` of the request, as `schild` in a named route does. An access lock has to cover its names on such a port too.
  - Deviation: `config_file` is gone as a package, but not what it did, because the commands of the host and the features still read `schild.yaml`. This lies in `core/caddy_config/settings_file.go`.
  - A Caddy built with the plugin whose sites the operator wrote has the websites its site blocks name (2026-12-27; before, all of it was one website and `name` was refused). Blocks without a name are the website `default`. Each handler tells `gateway_of_config` its name in Provision, so the names are complete when the apps start. Their hosts and the website of the error pages come from the provisioned routes (`caddy_config.WebsitesOfOwnSites`), read when the app `schild` starts. `rules` of one website is still refused there.
  - `core/sites` is gone. The websites of a config are one value that never changes, `modules.WebsitesOfConfig`, and `SchildCore` has `Websites` in place of `Sites`. The exception for a false positive lies in the dashboard, its only user.
  - The counters per website lie in `monitoring`. A website keeps its place there through every reload, and one that is gone keeps it until the next start. A new website takes a free place, or counts in `_other` when none is left. A request that ends after a reload counts for the website it began with, also when that is gone.
  - `monitoring.Request` has the new field `Website`. `websites.Input.MaxTracked` left the Go contract.
  - Changed: the old and the new websites are not known side by side during a reload any more. For a moment, a request that goes by its `Host` to a name that only the old config has belongs to no website. Locked websites are not affected, because `accesslock` refuses such a config.
  - Changed: with the monitoring off, the list of websites says `tracked` for the first 32, whatever `max_tracked` is. The log line `websites` at the start has only their count.
  - Fixed after the review, on 2026-12-24, each with a test that failed before:
    - `schild off` in a part of a site block without a host is refused (`TestSchildOffWithoutAHost`). Before, it opened every other backend of that block.
    - A request of a named route counts for the website of its site block, so a lock holds there (`TestLockHoldsInANamedRoute`). Each website gets its own copy of a named route, but only when some website of the Caddyfile has a `name`; without any name, requests are handled as before.
    - A block with neither host nor name still goes by the `Host`. When two websites share a host it got the earlier one, and a lock, the maintenance mode, a blocked address or a crawler rule of the later one did not hold on that port. Such a config is refused now, at a start and at a reload, and the error asks for a `name` in that block (`TestNameOfAWebsite`, `TestIngressReloadRefused`). This is the stricter reading: it does not look whether a request for the shared host can reach that block. The case of the reload came together with the fix and was not seen failing.
    - Open, read in the code and not tested: the same rule refuses a dynamic route of the API or the group that gives a host its second website. A stored route of that kind stops a start. To decide: whether a start leaves it out and names it, as it does with a route on a port that is not open.
    - Open, read in the code and not tested: on the port of a block with neither host nor name an exact host beats a wildcard. With the websites `*.example` and `a.example` on different ports, a lock on `*.example` does not hold for `a.example` there (`FEAT-09`).
    - A block without a host that gets its own `name` is a website of its own, so the locks of the two websites that share the host do not cover its port. `docs/gateway/02-betrieb.md` says so.
  - Left for later steps:
    - ADR-0014 still names `ingress.unprotected_sites`.
    - Of the German user docs only `docs/gateway/02-betrieb.md` is changed.
  - The whole suite ran at the end, see the state of the tests. The test lab, `pnpm check` of the dashboards and the build of the website did not run; in the client dashboard, descriptions in the generated API schema and one text were changed by hand. `TestMonitorPerWebsite` failed once, with one estimate of the visitors off, and passed in every run after that; the cause is not known. Worth a look: the old and the new config side by side during a reload with named routes, and the numbers per website after a reload.
- [x] Dynamic routes as a table in `schild.db`; several modules may add site blocks
  - The table `dynamic_routes` is migration 4 of `schild.db`. `routes.json` and `routes-handover.json` are not read. The list of routes that a gateway hands over when it gets a group is the column `hand_over` of the table; a route set without a group is marked at once. Routes are written with `synchronous=FULL`.
  - After an upgrade of the schema, the first start runs for a moment without the dynamic routes and then loads them. Only `Build` upgrades `schild.db`, and the site blocks are read before it.
  - The core keeps the site blocks of each module apart. A module sees and changes its own only. The Caddyfile that schild prints, the report of `schild ingress validate` and every error name the module.
  - Two modules conflict when they name the same host, whatever the scheme and the port. The operator against a module is left to Caddy, which refuses only the same address twice. The text of a module cannot use the snippets of the operator.
  - Changed: a site block of a module on a port that the Caddyfile does not open is now refused at a start and at a reload too. So a Caddyfile that loses the port of a stored route is refused, and the error names the module.
  - Fixed after the review, on 2026-12-24, each with a test that failed before. The first two take the stricter of two readings; the maintainer confirmed both on 2026-12-24. With `ingress.unprotected_sites` gone, a key of the API alone would otherwise switch the protection off; an unprotected host is `schild off` in the Caddyfile of the operator:
    - A route with `schild: false` is refused at the call with 400 and the reason. A stored one, or one from the group, stays held, is named in the log and is not served; it never becomes `schild off`, and it stops no start (`TestARouteWithoutSchildIsNotServed`, `TestAStoredRouteWithoutSchildIsNamed`). The contract of the group still accepts such a record. `TestEveryRouteRecordAGatewayWritesPassesTheReader` sets `schild: true` in its largest route now.
    - This replaces the line above for a start: a start leaves out the site blocks of a module on an address that the Caddyfile does not open, and names them (`TestAStartWithARouteOnAnotherPort`). A reload is still refused, until the route is gone or the Caddyfile opens the port. So a route set on another gateway of the group stops no start any more.
    - A route with `tls off` is taken next to a Caddyfile that has sites for HTTPS only (`TestSiteBlocksOnThePortOfTheRedirects`).
    - Open, read in the code and not tested: a route from the group whose host is also in the Caddyfile of this gateway stops the start, as before the rebuild. And while a route is held, setting another one is probably refused, because a load takes all routes together.
  - Two of the four cases of `TestRouteRemovedBeforeItsHandoverStaysRemoved` are gone, because they tested two files that no longer exist. `TestOneModuleAddsToTheCaddyfile` is replaced by tests with several modules, because its rule is reversed.
  - Two rules of the box about `for_caddy_config` became stricter:
    - A missing `schild.db` refuses a reload, because nobody can read the locks then. A missing row still means that nothing is locked. This replaces the note above.
    - `hot_path` refuses every change to what it puts in front of a server, and its check for backends without `schild` leaves out no server any more.
  - Left for a later step: the table is defined in `storage/store`. It can move to its feature, as the tables of the audit log did.
  - The whole suite ran at the end, see the state of the tests. Everything ran on macOS only; how the listening sockets behave at a reload on Linux was not tried. It was not checked that the new tests for the stricter rules of `hot_path` fail with the old code. `TestNoAttackPassesAReload` failed once on a busy machine with "too few requests for a test" and passed alone.
- [x] `stream_close_delay` of 5 minutes as a default, with the counters of open streams
  - The default holds for `upstream.url` too. A Caddy of the operator with the plugin does not get it, because the hooks that change a config do not run there.
  - An explicit `0` cannot be told from "no value" in the JSON of Caddy, so it becomes 5 minutes. `FEAT-01` says to use `1ms` instead. The same holds for `grace_period` and its 30 seconds.
  - The metrics are `schild_streams_open`, `schild_streams_on_replaced_config` and `schild_streams_ended_by_reload_total`, each with the label `website`. They count WebSockets only, not event streams or downloads, because `stream_close_delay` acts on nothing else. A request that passes two `schild` handlers counts once.
  - A stream that a reload ended is recognised by the close frame "going away" (1001) that Caddy writes. An application that sends this frame itself on a replaced config is counted too.
  - Deviation from section 3.13, question 7: over HTTP/3 the 5 minutes do not hold. By the code of Caddy and quic-go, `grace_period` ends requests over HTTP/3 at a reload, WebSockets included.
  - The whole suite ran at the end, see the state of the tests. WebSockets over HTTP/3 at a reload were only read in the code.
- [x] `grace_period` of 30 seconds outside a group too
  - The rule lies in `hot_path/for_caddy_config`, as proposed in section 3.9. It sets the value only where none is set. `cluster` changes the config before `hot_path` (the order of the module IDs), so `cluster.drain.grace_s` wins in a group, and a value of the operator wins everywhere.
  - Changed: outside a group, requests over HTTP/3 had no limit at a reload and now have 30 seconds. Downloads over HTTP/1.1 and HTTP/2 outlive the grace period at a reload; this was tried once, and no test keeps it.
  - Deviation from AC-16: a WebSocket over HTTP/2 does not open on a site with `schild`. The gate reads a request to its end first, and an extended CONNECT has no end. By the code the same holds for HTTP/3. Go also takes WebSockets over HTTP/2 only with `GODEBUG=http2xconnect=1`. The test of AC-16 therefore uses a site with `schild off` and sets this variable for its own process. `FEAT-01` lists the gap.
  - Open: whether WebSockets over HTTP/2 and HTTP/3 shall work on a site with `schild`. The gate would have to treat an extended CONNECT as a request without a body.
  - Left for the box with the German user docs: `docs/gateway/03-cluster.md` still says that every download, upload or stream breaks off when the grace period is over after a reload. For downloads over HTTP/1.1 and HTTP/2 this is not so.
  - The whole suite ran at the end, see the state of the tests. `TestAStopEndsWithAnOpenWebSocket` takes 30 seconds and is skipped in short mode; it passed once, before this step was put on top of the steps for the events and the audit log. Long downloads and WebSockets over HTTP/3 at a stop were only read in the code.

**The group and the rest**

- [x] `for_cluster` in `waf`, `servercheck`, `monitoring` and the others; `cluster` names no feature
  - Nine features have the folder: `accesslock`, `agentapi`, `allowlist`, `behaviour`, `crawlers`, `humancheck`, `monitoring`, `servercheck` and `waf`. Each service hands out what lies there, and `cluster` finds it in `Connect`. `TestClusterNamesNoFeature` refuses an import of another feature below `feature/cluster`. It covers the code, not the tests: one test of `cluster` reads an answer with requests through `monitoring/for_cluster`.
  - New contracts in `feature/cluster`: `HasGroupExchanges` (a module talks with itself on the other gateways), `HasFollowedKeys`, `HasSharedRequests` and `AddsVitals`. The messages between the gateways and `contracts/` are unchanged.
  - The handlers for other gateways are registered once with the node and call the exchange of the config in force. Two exchanges with the same name, or two handlers for the same kind of message, refuse the config.
  - The exchange of the hub rules lies in the state of `waf` and the one of the numbers in the state of `monitoring`, so both outlive a reload. The one of the server check belongs to one config. After a reload its digest is announced once more.
  - The open points of `modules.FindOrAbsent` above are settled for `cluster`: it asks with `NoSharedBlocks`, `NoSharedCounts` and `NoSharedRequests`, and does not ask for `waf.Rules` any more. `ShareCounts` says whether a module counts at all; without one, no handler is registered and the readiness does not wait for counts.
  - `cluster` does not ask for `servercheck.NoHostReports` any more either. A gateway whose build has no `servercheck` gives no answer to the question for its report, where it gave an empty one. The asking side treats both the same.
  - Deviation: `behaviour` shares its blocks and its counts from `impl`; only its settings and the blocks of its websites are in `for_cluster`. The blocks run under the locks of the engine and the counts are types of the engine, and a `for_` folder may not import `impl`. For the same reason `dynamic_routes` takes the routes of the group in `impl` and has no `for_cluster`.
  - Deviation: in `accesslock`, `agentapi`, `allowlist`, `crawlers` and `humancheck`, `for_cluster` says what is shared (keys, tables). Reading and storing a received value stays in `impl`, under the lock of the service, behind a small interface.
  - Deviation: `cluster` still decides when a gateway asks for single requests, because one message covers events, incidents and requests together. `monitoring/for_cluster` reads, checks and stores the requests; `cluster` carries them as bytes.
  - `monitoring.SharesMetrics` and `monitoring.SharesRequests` stay in the top package of `monitoring`, and `for_cluster` works on them.
  - `waf/for_cluster` stands in the list `notHotPath` of `arch_test.go`, because it notes in `schild.db` that the hub rules were reset.
  - Left for later steps:
    - Events, incidents and the audit log are still exchanged by `cluster` itself, from the store of the core. They can bring a `for_cluster` when they are modules.
    - When the storage or the audit log become features that `cluster` imports, `TestClusterNamesNoFeature` fails and needs a decision. For the jobs it is settled: `cluster` says in its own contract what it gives.
    - `cluster` still names keys and tables of others as text: the order of the first sync (`firstSync`), the accepted findings (`acceptedID`) and the tables that stay on one node (`perNodeTables`).
    - `cluster.Gateway`, `coreShares` in the core and `ReloadShared` of `waf.Rules` stay until the settings, the rule exceptions and the gate are modules.
  - The whole suite ran at the end, see the state of the tests. No test takes a group of two real gateways through a reload and then checks that the exchanges of the new config answer; a unit test covers one round only. The test lab did not run.
- [x] The rest of `cluster` out of the core: identity read-only, the join with the state in the `state_pool`, the node in `Load` and `Start`, `InService` and `Leaving` as a stage
  - `internal/core` imports nothing of `feature/cluster` any more, and the hot path does not either. `core/gateway_of_config` still does and stays on the list of AC-1.
  - The gateway joins its group in the `Build` of the first config, when the state in the `state_pool` is made. A reload gets the node that is there. `Load` opens the node and binds its port, once for all configs. `Start` has it take part.
  - Deviation: the read-only identity is `mesh.ReadIdentity` in `cluster/internal/mesh`, not a function of the contract. It creates and changes no file. Before the join of a first start there is no identity to read, so other modules take `cluster.HasGroup.Identity()` in `Connect`. `behaviour`, `humancheck` and `export` do. `SchildCore.InGroup` and `GroupHashKey` are gone.
  - `InService` and `Leaving` are the `GroupStage` in `cluster/for_hot_path`. Deviation: `cluster` therefore imports the contract of `hot_path`, which defines the stage, and `TestClusterNamesNoFeature` allows this next to the storage.
  - Two general interfaces are new in `core/modules`, and only `cluster` fulfils them today. `LeavesTraffic` (a service) has other machines send their requests elsewhere before the gateway stops. `HasStartOnlySettings` (a factory) names the settings that a reload may not change.
  - `schild cluster drain` is a host command of the module. A build without the module answers it with "unknown operation", not with "this gateway is no node of a group".
  - Two things differ at a start that fails. A node that cannot open is refused in `Load`, so before the entry about the applied config is written, not after it. Errors of the join and of the node begin with `module schild.cluster:`. A node key or a `cluster.db` that cannot be read is refused in the join already.
  - What the core still does for the group stands in the temporary struct `modules.ForCluster`: its shared values and tables, the erasure, the retry of the rules, the readiness, the root of the storage, the loaded config, the end of the process and the name in the events. It goes with the events, the audit log, the rule exceptions and the released clients.
  - Events and audit entries carry `Identity.NameInEvents`. `cluster` sets it on both logs through `ForCluster.NameGateway`, in the `Connect` of the first config and before either is written.
  - `caddyplugin` looks up `cluster.HasGroup` once per config after the start, for the storage of the certificates. `TestModulesAreLookedUpOnlyAtTheStart` exempts that one file.
  - When a Caddyfile gives another config than in the command, the error has advice for a gateway of a group. `core/caddy_config` now gives it when a module has put its own storage around the folder of the core, so it needs to know no group.
  - Left for later steps:
    - `events` and `audit_log` take their name from `cluster.HasGroup` when they are modules, and `ForCluster.NameGateway` goes then.
    - `cluster.Joiner` and `cluster.Membership` are used by the module `cluster` alone now and can go.
  - The whole suite ran at the end, see the state of the tests. The test lab did not run. Not tried: the drain behind a real load balancer, with SIGTERM and with `schild cluster drain`, and a group with gateways of an older build. No test checks the name of the NATS client in a group against a server.
- [x] `servercheck/for_monitoring`; the host sampler as `monitoring/internal/host_sampler`
  - The contract lies in `monitoring`: a module that knows the operating system is a `ProvidesOperatingSystem`, and it hands out an `OperatingSystemSource`. `servercheck` hands out its source once in `Connect`, and the monitoring asks it later, in the background. The value for "not there" is `UnknownOperatingSystem`; the monitoring then shows what the kernel says.
  - `monitoring` imports nothing of `servercheck` any more. `TestMonitoringNamesNoServerCheck` refuses it.
  - Deviation: the interface carries more than name, kernel and architecture, namely the end of support and the time of the report too. `getServerSnapshot` shows both today, and its answer stays the same.
  - Deviation: `TestHostOSOfALateReport` moved to `host_sampler`, and its fake is an `OperatingSystemSource` now, no longer a report as JSON. What it checks is unchanged. How the JSON of a report is read is tested in `servercheck/for_monitoring`.
  - The names say "operating system" because `servercheck.HostSystem` exists already and means something slightly different.
  - `for_monitoring` only reads the newest report. The cache, the retry times, the limit of two seconds and the limits on the length of a text stay in `host_sampler`.
  - The sampler outlives a reload. It therefore asks the state of `monitoring`, which passes the question to the module of the running config.
  - `host_sampler` also holds the sums per bucket (`HostValues`) and the types of the `getServerSnapshot` answer, because a sample is made of them.
  - `servercheck.NoHostReports`, which older notes above name, is gone: nobody asked for it any more. `servercheck.HostReports` stays as what `for_cluster` and `for_monitoring` ask of the feature.
  - New packages for tests: `internal/apptest/server_files` (a made-up `/proc` and `/sys`) and `internal/apptest/api_schema` (checks an answer against the schema of the dashboard API).
  - Left for later steps:
    - The table in section 3.5 has no row for `for_monitoring` yet. Its host is `feature/monitoring`, and it holds what the feature knows of the operating system.
    - The tests of `agentapi` and `dashboard` still have their own copies of the schema check. They can use `internal/apptest/api_schema`.
  - The whole suite ran at the end, see the state of the tests. No test changes the directory of the reports in a reload while the sampler goes on asking. The tests of the sampler ran on macOS with a made-up `/proc`; for Linux the two features were only checked with `go vet`. Three tests of `monitoring/internal` are skipped in short mode and did not run after the move: `TestQueryLatencyGuard`, `TestBreakdownBySiteLatency` and `TestMetricsSizeBound`. The test lab, the build of the website and `pnpm check` did not run either.
- [x] The test that the core imports no feature has an empty list of exceptions (AC-1)
  - `TestCoreImportsNoFeature` has no list any more. The core asks modules only what any module could answer. New in `core/modules` for this are `TakesRequests`, `ServesMetrics`, `ReloadsOnSignal`, `ChecksChangedSettings` and `ChecksOwnListener`.
  - Deviation: the test reads the code and skips the tests, as before. The tests of `internal/core` still run a whole gateway with its features and import them.
  - The app module `schild` (`caddyplugin/state.go`) now requires the hot path and the storage, before a gateway starts, and hands the hot path to the handlers. The core did this before, as the notes at `feature/hot_path` and `feature/storage` say.
  - Without a module that takes requests, `/readyz` never says ready. `/metrics` answers 404 when no module serves it.
  - `core/gateway_of_config` has an interface of its own for what it needs of the group (`SharesFiles`).
  - The command of a host puts its caller into the context (`host_commands.WithCaller`), and `audit_log` makes the origin of the entry from it.
  - Changed: the log lines `schild running` and `schild running as ingress` name the listener of every module that opens one, with the name of the module as the key. Before, they named only the dashboard. A dashboard that is switched off is no longer named.
  - The core no longer refuses two modules that both fulfil `agentapi.HasSwitch`, `dashboard.Pages` or `bots.Bots`. The modules that look for one of them in `Connect` still do.
  - Fixed after the review, on 2026-12-24:
    - The stub of the hot path in the tests of `internal/core` was only a `modules.TakesRequests`, so `agentapi` found no hot path in `Connect` and `TestFirewallBlocksLeaveOutOwnAndCapByPriority` failed before it checked a block. The stub is a `hot_path.HotPath` again and the test passes. Only the test code changed.
  - Left for a later step: the tests of `internal/core` that need features can move to their feature or to a build under `caddyplugin`.
  - The whole suite ran at the end, see the state of the tests. The start and the drain of a real group, `/readyz`, `/metrics` and every script that reads the key `dashboard` of the line `schild running` are worth a look in the test lab. `pnpm check` did not run.

**Around it**

- [x] Feature specs (code location notes, `FEAT-01`), `gateway/ARCHITECTURE.md`, `gateway/CODING_GUIDELINES.md`
  - The feature specs: all 17 were read and 16 changed; `FEAT-17` needed nothing. Beside the code location notes, these say something new:
    - `FEAT-01`: every module of the build runs. AC-12 is a route with `schild: false`, AC-13 a stored route on a port that the Caddyfile does not open.
    - `FEAT-04`: a website is its name, and a request has the website of its site block. Dynamic routes are a table in `schild.db`, and `schild: false` is refused or held (AC-4).
    - `FEAT-09`: a reload is refused for any change of how a locked website is served (AC-3), and a lock that is set during a reload waits (AC-4).
    - `FEAT-11`: the module `schild.events`, which stood in no spec, and that a website keeps its place in the counters over a reload.
  - `contracts/website-scope.md` changed too, although no note above names it: section 1 still said that a request always belongs to the website its `Host` resolves to. Only its text changed, no schema and no vector.
  - `FEAT-06` no longer says that an active wave triggers the browser check. The code does not do this, and `FEAT-08` listed it as a gap already. This is older than this RFC.
  - ADR-0002, 0003, 0004, 0007, 0008, 0011, 0014, 0015 and 0017 have a dated section "Notes" at the end, which names where the packages of the ADR lie now. ADR-0014 also says that `ingress.unprotected_sites` is `schild off`. No decision changed. The notes also cover packages that moved before this RFC.
  - Open, and named as gaps in the specs, read in the code and not tried:
    - A route of the group whose host is also in the Caddyfile stops the start (`FEAT-01`).
    - Setting a route while another one is held for its port is probably refused (`FEAT-01`).
    - A lock may not hold on the port of a site block with neither host nor name when two websites share the host (`FEAT-09`). Closed since: such a config is refused, see the box about the websites.
  - Open: `contracts/api/integration.openapi.yaml` promises the automatic blocks in `GET /blocks`, and the gateway does not list them. `FEAT-14` names the gap; the API document is unchanged.
  - Left for a later step: ADR-0001 speaks of 2,520 vectors, and `mise run //contract:test:vectors` counts 2341. A step that moves or renames a file after this one has to check the code location notes again.
  - `gateway/ARCHITECTURE.md` describes the core as mechanism only, the kinds of features, the four steps, the slots, how a module finds others, and what each test enforces. What described the wiring root and the components of the core is gone.
  - `gateway/CODING_GUIDELINES.md` has new hints: how an interface is named, helpers are methods, a file `impl/for_<host>.go` is there exactly when a guard names the host, a new interface gets a row in the overview. `feature/export` stays the model, with its new files `for_events.go` and `for_monitoring.go`.
  - `gateway/AGENTS.md`, `gateway/README.md` and `DEVELOPMENT.md` name the features, libraries and files of today. `DEVELOPMENT.md` marks the rewritten documents as open for human review.
  - Left as they are: the sections above this list, but for paths. The examples in 3.4 and 3.6 still show old names.
  - The whole suite ran at the end, see the state of the tests. `pnpm check` and the build of the website did not run. No human has read the rewritten parts of the documents yet.
- [x] One overview of what a module can do beyond `Build`, in `gateway/ARCHITECTURE.md` and on the website under `/developers`: every optional interface of a factory and of a service (`ChangesCaddyConfig`, `AddsSiteBlocks`, `LoadsStoredState`, `HasOwnListener`, …), also those a host module defines for its guests (`ProvidesAgentEndpoints`, `ProvidesDashboardEndpoints`, `HasSharedTables`, `HasPreflightChecks`, `HasGroupJobs`, `HasMetrics`, …), who defines it (the core or which host), when it is called, and one module that has it. A test keeps the overview complete
  - `gateway/ARCHITECTURE.md`, section 4: six tables, by who asks (the core, the hot path, `cluster`, the APIs, other features) and at the end what a module offers to those who look for it. Each row names the interface, the factory or the service, what it is for and when it is called, and a module that has it. `CalledFromHotPath` is one row.
  - One source: a module of the website (`site/modules/module-interfaces`) reads these tables when the site is built, and the view "Gateway internals" under `/developers` shows them. A row it cannot read fails the build of the site.
  - `TestOverviewOfModuleInterfaces` in `gateway/module_interfaces_test.go` compares the tables with the guards of all services and factories: a missing interface, one that no guard names, the wrong carrier and an example module without it are errors. So an interface without a guard is not noticed.
  - For that, `accesslock`, `allowlist`, `blocked_addresses` and `crawlers` have the guard for `CalledFromHotPath` and `hot_path` that for `modules.TakesRequests`. `cluster.ProvidesMembership` is gone: only the factory itself used it.
  - Not run yet: the build of the website, because its dependencies are not installed here. So the changed view is neither compiled nor seen in a browser; the reading of the tables was tried with Node alone.
- [ ] One way to name what a module can do (decided on 2026-12-24), as pure renames: `Provides<Thing>` with the method `<Thing>()` where the module gives its host something once (`HasPreflightChecks` becomes `ProvidesPreflightChecks`); `<Verb>s<Thing>` with the method `<Verb><Thing>` where the host calls the module at a moment (`ChangesCaddyConfig`); no prefix for the API of a module that others find (`HasGroup` becomes `cluster.Group`), and the large `Shares…` contracts are named after what is shared
  - Decided on 2026-12-24: the parameter of `Connect` and its type are named `builtModules modules.BuiltModules` (today `others Others`). The name says what holds there: every module is built, none is connected or has loaded. The own module is among them, so "others" was wrong. Finding becomes a method, which Go allows since 1.27: `builtModules.FindRequired[storage.Storage]()`, `builtModules.FindOrAbsent[geo.Geo](geo.NoGeo)`, and `builtModules.FindAll[T]()` in place of `All`.
  - Decided on 2026-12-24: a helper lives on the struct or interface it works on, so that it is found there; free utility functions are the exception. `apptest.Module[M](h)` becomes the method `h.Module[M]()`. A function whose first parameter is a struct of its own package, and that says something of this value or does something with it, becomes a method, without exception and also where it is not exported (`caddy_config.ValidateIngress(ing)` becomes `ing.Validate()`); a scan found 146 candidates in `gateway/internal`. What stays a function: a constructor, a function that takes a struct of options (`mesh.Open(Options)`), a helper on an interface (it stands right below the interface), and a comparison of two values of the same rank (`CheckUpstreamReload(running, next)`). `defaultTo`, which seven `config` packages have word for word, becomes one function in `lib`.
  - Built for `behaviour`, `allowlist`, `dashboard`, `core/gateway_of_config`, `servercheck`, `cluster`, `host/logcheck`, `tools/splittest`, `monitoring/internal`, `agentapi` and the engine of the WAF, and after them for `storage`, `core`, `core/caddy_config`, `events/stored_events`, `waf`, `crawlers`, `integrationapi` and the recorder of `monitoring`: 114 functions are methods now. `defaultTo` is `config_defaults.SetIfZero` in `lib`. `hot_path` has no such function left.
  - Open, and the reason why this box is not ticked: `knownOf` in `waf_crowdsec/update.go`, `costOf` and `bodyBudget` in `waf/impl/request_inspection` (on `EvalLimits`), and `caddyStorage` in `setup_wizard/internal` (on `caddyTakeover`) are still functions.
  - The type need not be a struct, and the value need not come first: `SSHSettings.passwordViaPAM()` works on a map, and `WarnExposed(log, listener)` is `Listener.WarnExposed(log)` now.
  - Some methods have a shorter name than the function had, because the type says the rest: `ing.Validate`, `RetentionConfig.with` (was `effectiveConfig`), `route.withoutMatcher` (was `siteRoute`), `EventRow.class`, `AlertFilter.query`.
  - Left a function, to decide: helpers on a type that is an alias of a type of another package (`Request` and `Response` in `behaviour_engine`); `command_line.Register(Command)`, which adds to the list of commands. `gateway/CODING_GUIDELINES.md` and the shape test name this call as it is.
  - Left for a later step: `waf.CRSInForce(Rules)` and `modules.CheckSlots(SchildService)` are helpers on an interface and do not stand right below it yet. Helpers in test files stay functions.
  - Finding is built as decided: `Connect(builtModules modules.BuiltModules)` with the methods `FindRequired`, `FindOrAbsent` and `FindAll` (was `All`). Where Go infers the type, the call does not name it: `builtModules.FindOrAbsent(cluster.Alone)`. `TestModulesAreLookedUpOnlyAtTheStart` looks for the names of the methods on any value. In tests, `h.Module[M]()` finds a module of the gateway.
  - The new names of the interfaces, as pure renames. The files `shares_*.go` of the renamed contracts have new names too. Notes above that name an old one stand as they were built.
    - `core/modules`: `HasOwnListener` is `ProvidesOwnListener`, `AddsSiteBlocks` is `ProvidesSiteBlocks`, `ServesMetrics` is `ProvidesMetricsHandler`, `TakesSettings` is `UsesSettings`, `AnswersCalls` is `EndsCalls`. The method of `ChecksChangedSettings` is `CheckChangedSettings`.
    - `core/host_commands`: `HasCommands` is `ProvidesHostCommands`. `core/gateway_of_config`: `SharesFiles` is `SharedFiles`.
    - `cluster`: `HasSharedTables`, `HasSharedValues`, `HasFollowedKeys`, `HasGroupExchanges`, `HasSharedRequests` and `HasJobsOfGroup` begin with `Provides` now. `Joiner` is `ProvidesMembership`, `HasLocalRules` is `ProvidesLocalRulesText`, `HasGroup` is `Cluster`. `SharesBlocks`, `SharesCounts` and `SharesRequests` are `SharedBlocks`, `SharedCounts` and `SharedRequests`.
    - `monitoring`: `SharesRequests` is `SharedRequestRing`, so the name no longer exists twice. `SharesMetrics` is `SharedMetrics`, `HasStorageBounds` is `ProvidesStorageBounds`, `ProvidesOperatingSystem` is `ProvidesOperatingSystemSource`.
    - What other features ask of a module: `preflight.ProvidesPreflightChecks`, `jobs.ProvidesGroupJobs`, `metrics.ProvidesMetrics` and `geo.ProvidesDatabaseSource` began with `Has`.
    - The API of a module that others find: `servercheck.HasServers` is `Servers`, `agentapi.HasSwitch` is `AgentAPI`, `hot_path.HasRulesSwitch` is `RulesSwitch`, `events.HasObservers` is `ObservableEventLog`, `audit_log.SharesEntries` is `SharedEntries`.
    - Only the method changed: `dashboard.ReadsListener` has `ReadListener`, `behaviour.EndsBlocks` has `EndBlocks`.
  - Deviation: `HasGroup` is `cluster.Cluster` and not `cluster.Group`, because `Group` is the interface of the node in its group already. `agentapi.Switch` and `events.EventLog` were taken as well.
  - `ProvidesSiteBlocks.SiteBlocks` takes the data directory as an argument, and `LocalRulesText` is asked with each status and not once. Both are named `Provides<Thing>`, because they only hand something over.
  - Left as they are, because no pattern fits:
    - a method for one item: `TakesGroupRoutes`, `ForgetsErasedClients`, `ReleasesIncidents`;
    - several methods: `TakesRequests`, `PausesChangesDuringReload`, `SharesForAbsentModules`, `PlansStorage`;
    - a question to the module: `HasWebsiteSettings`, `HasStartOnlySettings`, `LoadsSiteBlocks`;
    - a role for those who write: `EditsAllowlist`, `EditsReleasedClients`, `KeepsSettings`, `RecordsChanges`;
    - a step of section 3.4: `ConnectsToOthers`, `LoadsStoredState`.
  - To decide: whether `SharedBlocks` and `SharedCounts` get a `Provides` interface that hands them out, as `SharedRequests` has one. Today the service itself fulfils them. Also whether `SharesForAbsentModules` and `KeepsSettings` get other names.
  - The documents use the new names. The examples in sections 3.4 and 3.6 still have old ones.
  - The whole suite ran at the end, see the state of the tests. No test names the claim on the temporary directory (`tmpdirClaim.release`), only its callers use it. `pnpm check` and the build of the website did not run. For Linux the code was only checked with `go vet`.
- [x] The folders `for_<host>` become files `impl/for_<host>.go` (section 3.5), one commit per feature; a part that stands for itself becomes a package below `impl` named after what it holds. The shape test checks the file against the guards
  - Built for 29 folders of 15 features (`for_cluster`, `for_dashboard_api`, `for_agent_api`, `for_integration_api`, `for_preflight`, `for_monitoring`). After them for every `for_caddy_config` (`accesslock`, `cluster`, `hot_path`) and every `for_storage` (`audit_log`, `behaviour`, `dashboard`, `events`, `waf`). The nine folders `for_hot_path` went with the box about `CalledFromHotPath`, so no folder `for_<host>` is left.
  - A factory lies in `caddymodule` and can have no method in `impl`. Where the factory fulfils the contract (`for_preflight` of `behaviour`, `dashboard`, `geo`, `storage`, `waf`), `impl/for_preflight.go` holds a function `PreflightChecks`, and the factory calls it in one line.
  - Interfaces that only a folder asked are gone: `crawlers.CrawlerPolicies`, `humancheck.HumanCheckPolicies`, `dynamic_routes.DynamicRoutes`, `integrationapi.PortalKeys`, `servercheck.HostReports`, `waf.ChecksStoredSettings`, `behaviour.ReadsStoredSettings`.
  - The exchange of the metric buckets is the package `monitoring/internal/metrics_exchange`.
  - The tests of `servercheck` for the group and the monitoring use stored reports in place of a fake in memory, and carry the tag `!release` now.
  - No service exists while a config is changed or checked. So `impl/for_caddy_config.go` holds functions (`ChangeCaddyConfig`, `CheckCaddyConfig`, `CheckUnknownSites`), and the factory calls them in one line each. The one of `cluster` passes its `Membership`. No rule and no error text changed.
  - New packages below `impl`: `accesslock/internal/served_routes` finds the routes, certificates and settings that serve a website. `hot_path/internal/no_backend_without_schild` refuses a backend without `schild`. `hot_path/internal/hardened_servers` puts the wrapper and the routes of schild into every server and checks that they are still there. The open streams, the grace period and the warning about trusted proxies are in `hot_path/internal/for_caddy_config.go`.
  - Deviation: `for_storage` became no file `impl/for_storage.go`, but a package `impl/<name>_tables` that holds only the description of the tables. `storage/store` imports the tables of every feature, also of one that a build leaves out, and `impl` imports `storage/store` for its queries, so a file in `impl` would be an import cycle. The store therefore imports a package below the `impl` of five features. `definesTables` in `arch_test.go` allows exactly this path. The notes above that name a folder `for_storage` or `for_caddy_config` stand as they were built.
  - The shape test refuses every folder `for_<host>` of a feature, without an exception.
  - Left for a later step: `TestMonitorPerWebsite` in `monitoring/internal` fails now and then at its count of visitors (3 of 1500 runs). This step did not change that package.
  - The shape test compares the files with the guards: `impl/for_<host>.go` is there exactly when a guard of `<Name>Service` or `<Name>ServiceFactory` names an interface of that host. The three APIs keep the names `for_dashboard_api.go`, `for_agent_api.go` and `for_integration_api.go`. An interface of the core counts only when it is about the config of Caddy (`for_caddy_config.go`); `ProvidesHostCommands` keeps `impl/host_commands.go`.
  - So some methods moved out of the file of their service: `dynamic_routes` has `for_cluster.go` and `for_caddy_config.go`, `humancheck` has `for_jobs.go`, `storage` has `for_hot_path.go`, `export` has `for_events.go` and `for_monitoring.go`. The two files `waf/impl/rule_exceptions/for_cluster*.go` are `exceptions_of_group*.go`, because `for_` belongs to `impl` alone.
  - `called_from_hot_path.go` is there exactly when the hot path looks for the feature. The exception is `metrics`: the hot path takes its counters once, in `Connect`.
  - The whole suite ran at the end, see the state of the tests. `pnpm check` and the build of the website did not run.
- [x] German user docs (`schild off`, the name of a website, WebSockets over a reload)
  - The pages, all in `docs/gateway/`:
    - `02-betrieb.md` has two new sections. "Websites im Caddyfile" covers `schild`, `schild off` and `schild { name … }` with snippets, what belongs to the name of a website and what a new name does. "Offene Verbindungen bei Reload und Stopp" covers the 5 minutes for WebSockets, the 30 seconds for requests, `1ms` in place of `0`, and HTTP/3. The upgrade part, the notes on the plugin, the way back to Caddy, the metrics and the known limits follow.
    - `00-installieren.md` has `schild off` and the way back to Caddy, `01-funktionen.md` where the list of websites comes from, `04-integration-api.md` that the ID of a website is its name, and `README.md` the new contents.
    - `03-cluster.md` no longer says that a long download over HTTP/1.1 or HTTP/2 breaks off after a reload. It also says that a website needs the same name on every gateway.
  - This settles the two notes above that left work for the user docs, at the websites from the site blocks and at `grace_period`.
  - The docs name two limits: WebSockets open only over HTTP/1.1 on a website with `schild`, and a Caddy built with the plugin gets neither the 5 minutes nor the 30 seconds by default.
  - Open, read in the code and not tried: `accesslock` compares the names only when a config is running. After a restart with another first host, a locked website is open under its new name. The docs warn of this; a warning or a refusal at the start is to decide.
  - Open: the docs say to set the routes of `/api/v0/routes` again after the upgrade. Whether a group brings them back from its records in `cluster.db` was not checked.
  - Open: with a refused Caddyfile, `schild preflight` prints `result: REFUSE (Caddyfile)`, then `result: PASS` for its own checks of the keys, and then the error. The docs do not mention it.
  - Left for the next release: `00-installieren.md` still names the image `0.1.0-alpha.17`, which does not know `schild off`.
  - The whole suite ran at the end, see the state of the tests. The build of the website did not run. The snippets for `schild`, `schild_name` and `schild_off` went through `schild ingress validate --adapt-only` only. What the docs say about open connections was taken from the notes above and `FEAT-01` and not tried again.
- [x] The files that lie directly in `internal/core`
  - The claim on `TMPDIR` is in `lib/body_temp`. `lifecycle.go` and `loops.go` are gone: `Component`, `Reloadable` and `Cleaner` had no user but their test. The one loop of the core starts in `Gateway.Loops`. Six small files joined the files of their subject.
  - The tests of a feature in a whole gateway moved from `internal/core` to `feature/<name>/test`, without a change to what they check. What several of them need is in `apptest`, `apptest/group_of_gateways`, `apptest/reload_bench` and `apptest/api_clients`.
  - The tests of the core in a whole gateway are in `core/test`. In `internal/core` lie only tests of its private parts.
  - `core/for_tests.go` (tag `!release`) gives the tests outside of the core what they need of a `Gateway`.
  - `TestModuleImports` lets everything below `internal/apptest` import any `impl`, and refuses an import of `internal/apptest` in code that is no test.
  - `mise run //gateway:test` runs `splittest` for each of these packages. `mise run //gateway:test:unit` leaves them out.
  - The clock for the tests of `bots` lies in `bots` (`botstest.StopClockAtShippedRanges`), not in `SchildCore`.
- [ ] ADR for the lasting rules, with the acceptance of this RFC
- [ ] Independent review (tier 3)
- **State of the tests** (2026-12-24)
  - Everything ran on macOS, and the Go tests ran in short mode.
  - On `105782f1`, the last commit before this note, the whole suite ran without a result from the test cache: the build of the gateway, `mise run //contract:test:vectors`, `contract` with and without the tag `release`, `mise run //gateway:test` (with `internal/core`, `caddyplugin` and the architecture tests), `mise run //lab:test`, `mise run //relay:test`, `mise run //tests/adversaries:test`, the unit tests of `tests/testlab` and `check-specs.py`. All of it passed except one test. `mise run //gateway:test:race` passed on the same commit, and the race detector found nothing.
  - The one red test is `TestModeIsGone` in `contract/config`, with the tag `release` only. It was red before the rebuild too. A release build refuses the profile `test` with another text than the test expects.
  - Fixed on the way:
    - On `e4eeae97`, `mise run //gateway:test` stopped before its first test, because two files that need the test harness had no build tag for a release build. This is fixed in `0c299180` and `e00f05b3`, and `mise run //gateway:test` passed on `e00f05b3`. `mise run //gateway:test:race` had passed on `e4eeae97`.
    - `TestFirewallBlocksLeaveOutOwnAndCapByPriority` ended before it checked a block, because its stand-in for the hot path was too small. This is fixed in `916cdf9e`.
    - The last run on `105782f1` needed no fix.
  - Tests that failed now and then: `TestMonitorPerWebsite` (3 of 1500 runs), `TestNoAttackPassesAReload` (once, on a busy machine) and `TestAccessSiteLock` (once, while its temporary folder was removed). None of them failed in the last two runs. The causes of the first and the third are not known.
  - Skipped in the last two runs:
    - Five tests of `internal/core` that need a variable in the environment: `TestTransferRateOfRequests` and `TestIdleCostOfAGroup`, which measure, and the three `TestMixedVersion…`, which need the test binary of an older build (`scripts/mixed-version-test.sh`). So a group of gateways of different versions is not tested.
    - The tests that short mode leaves out, among them `TestAStopEndsWithAnOpenWebSocket`, the limits of size and memory in `storage/store`, `monitoring` and `behaviour`. `TestFanout10k` of the relay ran with 1000 clients instead of 10000.
  - Not run:
    - `pnpm check` of the dashboards and the build of the website, because `node_modules` is missing in this environment.
    - The test lab as a stack. One try on `e00f05b3` did not get it to start, because the environment refused a `chmod` on the test keys. So it says nothing about the gateway.
    - Anything on Linux, with the tests that run there only.

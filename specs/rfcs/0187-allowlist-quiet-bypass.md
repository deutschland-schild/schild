---
id: RFC-0187
title: Optional quiet flag on bypass_waf own IPs to skip request monitoring and events
status: implemented
tier: 2
area: gateway
issue: "187"
pr: ""
updated: 2027-01-01
summary: Adds an optional boolean quiet flag on operator bypass_waf allowlist entries so uptime and health-check pings skip event logging, hourly event summaries, traffic monitoring, request lists (dashboard and Integration API), and request exports, while keeping hard-limit refusals, incidents, and audit entries.
---

# RFC-0187: Optional quiet flag on `bypass_waf` own IPs to skip request monitoring and events

## 1. Problem & Goal

An operator adds an uptime monitoring server as an own IP with `bypass_waf`:

```caddyfile
{
	schild {
		allowlist {
			entry 198.51.100.10 {
				label "Uptime monitoring"
				level bypass_waf
				expires never
			}
		}
	}
}
```

The monitor polls `GET /healthz` every few seconds. Because `bypass_waf` only skips WAF and behaviour checks, every ping still enters `events` (where `isLogged` treats every own address as remarkable and writes 100% of its requests without sampling) and `monitoring`: it fills **Ereignisse**, hourly event summaries, the request ring, the dashboard's **Anfragen** list, the Integration API (`GET /integration/v0/requests`) and request exports, and inflates website traffic counters.

This RFC adds an optional boolean `quiet` flag (default `false`) to operator `bypass_waf` allowlist entries (`quiet on` in the Caddyfile, `--quiet` on `schild allow`, `quiet: true` in the dashboard API). When `quiet` is `true`, requests from that own IP (whether passed or answered by a website lock or maintenance page) skip normal event logging (`hot_path/bookkeeping.go`, `events/internal/for_hot_path.go`, `events/internal/hourly_summaries.go`) and `monitoring` (`Monitor.Finished`), keeping event lists, request lists, and traffic figures focused on real visitors while preserving hard-limit refusals (`LimitCode != ""`), requests that drew an incident, audit entries, and explicit visibility for normal `no_block` and non-quiet `bypass_waf` entries.

## In the code

```text
gateway/feature/
  allowlist/
    called_from_hot_path.go          OwnAddress gains Quiet bool
    config/allowlist_config.go       EntryConfig gains Quiet bool (validated: bypass_waf only)
    internal/
      allowlist_state.go             MatchFor prefers quiet bypass_waf when multiple bypass_waf entries match
      called_from_hot_path.go        Lookup copies entry.Quiet into OwnAddress.Quiet
      allowlist_service.go           Reload copies config EntryConfig.Quiet into store.AllowEntry
      requested_allowlist_entry.go   RequestedAllowlistEntry gains Quiet bool (validated: bypass_waf only)
      for_dashboard_api.go           AllowlistEntry / allowlistInput carry quiet
      command_allow.go               `schild allow` gains --quiet flag and list output
  storage/store/
    migrate.go                       migration v7: ALTER TABLE allowlist ADD COLUMN quiet INTEGER NOT NULL DEFAULT 0
    records.go                       AllowEntry gains Quiet bool; ListAllow/GetAllow/AddAllow/AuditState
    shared.go                        sharedTablesOfStorage["allowlist"] appends "quiet"
  hot_path/
    finished_request.go              FinishedRequest.SuppressedByQuietAllowlist() (Quiet && LimitCode == "" && Incident.IsZero())
    internal/request_path/
      bookkeeping.go                 isLogged returns false, false early when SuppressedByQuietAllowlist()
  events/
    internal/
      for_hot_path.go                EventsState.Finished and Log.Finished return early when SuppressedByQuietAllowlist()
      hourly_summaries.go            countFinished returns early when SuppressedByQuietAllowlist()
  monitoring/
    internal/for_hot_path.go         Monitor.Finished returns early when SuppressedByQuietAllowlist()
```

- **Who calls whom:** `hot_path` already calls `allowlist.CalledFromHotPath.Lookup(...)` and stores the returned `allowlist.OwnAddress` in `FinishedRequest.Facts.Allowlist`. Before calling listeners, `hot_path` computes `Logged`/`Sampled` in `isLogged`, then invokes `events.EventsState.Finished(FinishedRequest)` and `monitoring.Monitor.Finished(FinishedRequest)`. All three check `request.SuppressedByQuietAllowlist()`. No new cross-module dependency is introduced.
- **APIs (short sketch):**
  ```go
  // gateway/feature/allowlist/called_from_hot_path.go (existing struct, +1 bool field)
  type OwnAddress struct {
      Level     allow.Level
      OfWebsite bool
      Quiet     bool // true only when an operator bypass_waf entry sets quiet
  }

  // gateway/feature/hot_path/finished_request.go
  func (r *FinishedRequest) SuppressedByQuietAllowlist() bool {
      return r.Facts.Allowlist.Quiet && r.LimitCode == "" && r.Incident.IsZero()
  }

  // gateway/feature/events/internal/for_hot_path.go & monitoring/internal/for_hot_path.go
  if request.SuppressedByQuietAllowlist() {
      return
  }
  ```
- **What gets public:** `allowlist.OwnAddress.Quiet`, `hot_path.FinishedRequest.SuppressedByQuietAllowlist`, `config.EntryConfig.Quiet`, `store.AllowEntry.Quiet`, dashboard API JSON field `quiet` on `AllowlistEntry`, `AllowlistInput`, and `AllowlistPatch`, and CLI flag `--quiet` on `schild allow`. Each is consumed directly by `hot_path`, `events`, `monitoring`, the Caddyfile parser, SQLite storage, the dashboard UI, and operators.
- **Outside of `gateway/feature/allowlist/`:**
  - `gateway/feature/storage/store/` owns the `allowlist` SQLite table, its migration (`v7`), and its `sharedTablesOfStorage` column list.
  - `gateway/feature/hot_path/` owns `FinishedRequest.SuppressedByQuietAllowlist()` and `isLogged` (preventing quiet requests from entering the event stream or consuming sampling budget).
  - `gateway/feature/events/internal/` owns `EventsState.Finished`, `Log.Finished`, and `hourlySummaries.countFinished` (omitting suppressed quiet requests from both request events and hourly summaries while keeping hard-limit refusals and incidents).
  - `gateway/feature/monitoring/internal/for_hot_path.go` owns `Monitor.Finished` and is the single gate before summaries, the request ring (dashboard + Integration API), and `RequestObserver` (request export).
  - `contracts/api/client-dashboard.openapi.yaml` and `dashboard/apps/client-dashboard/` expose the checkbox and badge to operators.
- **Alternatives and costs:**
  - *Read-time query filter (`?exclude_own_ips=true`):* avoids migration v7, but monitoring pings still inflate traffic metrics, fill the event store and hourly summaries, evict real visitors from the request ring, and require every API client to pass the filter.
  - *Third `allow.Level` enum value (`bypass_quiet`):* avoids migration v7, but widens the `allow.Level` contract enum and breaks callers comparing `level == allow.BypassWAF`.
  - *Cost of migration v7:* one `ALTER TABLE allowlist ADD COLUMN quiet INTEGER NOT NULL DEFAULT 0` with automatic `schild.db.backup-v6` backup on first start; during a rolling cluster upgrade between v6 and v7 nodes, `SwapShared` refuses mismatched allowlist column dumps until all nodes are upgraded, matching existing cluster upgrade rules.

## 2. Scope & Non-Goals

- **In scope:**
  - Optional `quiet: bool` (default `false`) on operator `allowlist` entries with `level: bypass_waf` across Caddyfile (`quiet on`), CLI (`schild allow --level bypass_waf --quiet`), dashboard API & UI, SQLite `allowlist` table (migration v7), audit log (`AuditState`), and cluster `SharedTable("allowlist")` sync.
  - Skipping normal request events, hourly event summaries, and `Monitor.Finished` when `request.SuppressedByQuietAllowlist()` is `true` (whether passed or answered by a website lock or maintenance page), excluding matching requests from dashboard **Ereignisse** and **Anfragen**, hourly summaries, traffic summaries, Integration API `/requests`, and event/request exports.
  - Keeping hard-limit refusals (`LimitCode != ""`), requests that drew an incident, audit entries, and full logging for `no_block` and non-quiet `bypass_waf` entries.
- **Explicitly out of scope:**
  - Allowing `quiet: true` on `no_block` entries or on website-scoped Integration API allowlist entries (`website_allowlist_v1` is always `no_block`).
  - Suppressing Caddy's own HTTP access log (operators control Caddy's `log` directive separately).
  - Skipping hard limits (`admitRequest`) or Prometheus/gateway process health checks.

## 3. Proposed Behavior & Interfaces

- **Validation rule:**
  - If `quiet` is `true` and `level` is not `bypass_waf`, refuse the entry at config load/reload (`allowlist.entry <addr>.quiet`), in `RequestedAllowlistEntry.Validate` (`quiet`), on `POST /allowlist` / `PATCH /allowlist/{id}`, and on `schild allow`.
  - If multiple operator `bypass_waf` entries match the same client IP and at least one has `quiet: true`, `OwnAddress.Quiet` is `true`.
  - If an entry is expired, it does not match (neither `Level` nor `Quiet`).
- **Affected Feature Spec(s):** `specs/features/allowlist-and-blocks.md` (`FEAT-10`), `specs/features/monitoring-and-request-ring.md` (`FEAT-11`).
- **Contracts / Schemas / OpenAPI:** `contracts/api/client-dashboard.openapi.yaml` (`AllowlistEntry.quiet`, `AllowlistInput.quiet`, `AllowlistPatch.quiet`) and generated `dashboard/apps/client-dashboard/src/api/generated/schema.ts`.
- **CLI / Config / UI:**
  - Caddyfile: `quiet on` / `quiet off` inside `schild { allowlist { entry <addr> { ... } } }` (default `off`).
  - CLI: `schild allow <target> --level bypass_waf --quiet ...`; `schild allow list` notes `quiet` when set.
  - Dashboard UI: checkbox in `AllowIpDialog.vue` shown when **Filter überspringen** (`bypass_waf`) is selected („Nicht in Ereignissen, Anfragen & Traffic erfassen“), and a subtle indicator on the **Eigene IPs** table (`OwnIpsView.vue`) for quiet entries.

## 4. Acceptance Criteria

- **AC-1:** Given an operator `bypass_waf` entry with `quiet: true`, when that IP sends normal requests through the gateway (passed) or hits a website access lock / maintenance page (`503`/`403` without an incident), then `Logged` is `false`, no request event is written, hourly event summaries do not increment, and `Monitor.Finished` records nothing (absent from dashboard **Ereignisse** and **Anfragen**, traffic counters, Integration API `/requests`, and exports).
- **AC-2:** Given an operator `bypass_waf` entry with `quiet: false` (default), when that IP sends requests, then request events (logged without sampling), hourly summaries, and `Monitor.Finished` record them as before.
- **AC-3 (Hard limits & incidents):** Given an operator `bypass_waf` entry with `quiet: true`, when a request is refused by a hard limit (`LimitCode != ""`) or draws an incident, then it is NOT suppressed (logged, counted in hourly summaries, and recorded in monitoring as usual). Audit entries for allowlist changes stay recorded.
- **AC-4 (Error / boundary case):** Given `quiet: true` with `level: no_block`, then Caddyfile `Check()`, `POST /allowlist`, `PATCH /allowlist/{id}`, and `schild allow` refuse the entry naming `quiet`.
- **AC-5 (Precedence):** Given two overlapping operator `bypass_waf` entries where one has `quiet: false` and one has `quiet: true`, `Lookup` returns `OwnAddress{Level: BypassWAF, Quiet: true}`.
- **AC-6 (Storage & cluster):** Opening a schema-v6 `schild.db` with `OpenMigrate` upgrades cleanly to v7 (`quiet` defaults to `0`), persists `quiet: true` across restarts, and replicates `quiet` across cluster nodes via `SharedTable("allowlist")`.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** Only the gateway operator can set `bypass_waf` and `quiet` (never website portal keys). Because `quiet` requires `bypass_waf` (and explicit `confirm_bypass: true` in the dashboard), operators already acknowledge the trust boundary for that monitoring or deploy server. Adding `quiet` reduces stored IP/path data by not writing health-check pings into the event store or request ring at all, while retaining hard-limit refusals and incidents for operational visibility.
- **Hot-path impact:** Zero additional allocations or locks. `Lookup` copies one `bool` from the already-matched `CompiledAllowlistEntry`; `isLogged`, `EventsState.Finished`, and `Monitor.Finished` check `SuppressedByQuietAllowlist()` and return immediately, reducing CPU and disk I/O under frequent monitoring pings.
- **Failure mode & rollback:** Forward-only SQLite migration v7 creates `schild.db.backup-v6` before altering `allowlist`. Rollback restores the backup file if needed.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [x] Go unit + hot-path + migration + cluster tests (`gateway/feature/storage/store`, `gateway/feature/allowlist/...`, `gateway/feature/hot_path/...`, `gateway/feature/events/...`, `gateway/feature/monitoring/...`, `gateway/feature/dashboard/internal`, `gateway/feature/cluster/test`)
  - [x] Dashboard typecheck, lint, tests & build (`cd dashboard && pnpm check`)
  - [x] Spec validation (`python3 scripts/check-specs.py`)
- **Living Feature Spec(s) to update:** `specs/features/allowlist-and-blocks.md`, `specs/features/monitoring-and-request-ring.md`
- **German user docs to update:** `docs/gateway/02-betrieb.md`, `docs/gateway/05-caddyfile.md`, `gateway/README.md`
- **ADRs created or superseded:** none

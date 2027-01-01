---
id: FEAT-11
title: Traffic Monitoring, Request Ring, Geo & Disk Budget
domain: platform
status: live
updated: 2027-01-01
summary: Records fixed-size time-series metrics (metrics.db), a bounded local request ring (up to 14 days by default), local GeoIP enrichment, Prometheus metrics, and disk-fill projections.
---

# FEAT-11: Traffic Monitoring, Request Ring, Geo & Disk Budget

## 1. Purpose & Scope

Provides real-time and historical traffic/server visibility without external APM tools, visitor cookies, or unbounded disk growth.

## 2. Behavior & Rules

- **Fixed-size metric rings (`metrics.db`, layout 3, `gateway/feature/monitoring/internal`):**
  - Records every request at its end, as a listener of the hot path (`internal/for_hot_path.go`; ~0.55 µs, 0 allocations on common path) into three fixed rings (`10 s`, `1 min`, `10 min` slots: defaults `2160 + 2880 + 2016`), plus 10-second `/proc` & `/sys` host metrics (CPU, RAM, disk, network, bounded socket sampling). Requests matched by an operator `bypass_waf` allowlist entry with `quiet` set skip `Monitor.Finished` unless they hit a hard limit or drew an incident (excluded from summaries, dashboard/Integration API request lists, and request exports; [`RFC-0187`](../rfcs/0187-allowlist-quiet-bypass.md)). Reads over the 10-minute ring take the running bucket from its finished minutes, so KPIs, breakdowns and series show a stopped request after about a minute; the running bucket alone is no gap. Lists that exist only per website in the 10-minute ring (a filtered top list) still wait for the end of the bucket.
  - Tracks up to `monitoring.websites.max_tracked` websites individually (default `32`, configurable `1..4096`, overflow under `_other`). A website keeps its place through every reload, and one that is gone keeps it until the next start. A new website takes a free place, or counts under `_other` when none is left. Unique visitors use HyperLogLog (~±3.3% standard error) and 7-day in-memory Bloom filters. Top-K lists (`K = 64`) report maximum overcount `error` and truncate keys at 64 bytes.
  - File size stops growing once every ring slot is filled (`MetricsBoundBytes` formula: ~157 MiB with 0 websites, ~573 MiB worst-case with 32 websites).
- **Local request ring (`gateway/feature/monitoring/internal/request_ring`):**
  - Stores individual requests (redacted real path, full IP, full User-Agent, status, latency, rules, geo) in bounded local segments (`monitoring.requests.max_size`, `monitoring.requests.keep` default `30d` capped by `storage.keep_raw_ips` = **14 days / 336 h** by default).
  - Pins context around incidents for `min(keep_events, keep_raw_ips)`.
- **Local GeoIP (`gateway/feature/geo/internal`, Caddy module `schild.geo`):**
  - Default image embeds pinned DB-IP Lite (country + ASN, CC BY 4.0) with AS-org net-class heuristic (`hosting`, `education`, etc.).
  - Its settings are the block `geo` of the global option `schild`.
  - Optional BYOK enrichment (`provider: ipinfo | maxmind`, `token_file` or `SCHILD_GEO_TOKEN`, `auto_update_interval 1d`): downloads database locally over HTTPS with zero visitor data sent outbound.
  - A reload takes over `geo`. The updater of the new config waits until the one before has ended, and after a failed download a reload with the same `geo` settings tries no sooner than an hour after the failure. In a build without the module every address is unknown (`ZZ`, net class `unknown`, also for `100.64.0.0/10`).
- **Disk budget & fill projection (`gateway/feature/storage/internal/diskbudget`):**
  - Startup/preflight refuses if `storage.max_size` (+10% + WALs) + `MetricsBoundBytes` + `monitoring.requests.max_size` exceeds filesystem total capacity. Before a gateway runs, the factory of the module says what the monitoring may store (`monitoring.PlansStorage`), filled with the settings of the config; settings it cannot run with are refused.
  - Hourly runtime check raises `storage_budget` and `disk_fill_projection` (<14 days left) health hints.
- **Events and incidents (`gateway/feature/events`, Caddy module `schild.events`):** The hot path decides whether a request writes an event, and the module makes it at the end of the request. Events and incidents go through bounded queues to `schild.db`, so no request waits for the disk; a full queue drops and counts (`schild_events_dropped_total`, `schild_incident_hits_dropped_total`). Every request counts in the hourly summaries, except requests suppressed by an operator `bypass_waf` allowlist entry with `quiet` set (hard-limit refusals and incidents still count and write events; [`RFC-0187`](../rfcs/0187-allowlist-quiet-bypass.md)). The queues outlive a reload. A build without the module writes nothing down, and a blocked request still gets a number on its page.
- **Prometheus listener (`metrics.listen`, default `127.0.0.1:9101`):** Serves `/metrics` (zero visitor-identifying labels), `/healthz`, and `/readyz`. The counters belong to the Caddy module `schild.metrics` and outlive a reload. A build without it answers `/metrics` with 404 and keeps the other two.
- **Optional external event/request export (`gateway/feature/export/internal`, Caddy module `schild.export`, `RFC-0145`):** Off by default. Its settings are the block `export` of the global option `schild`. Fans out locally written events (`events.EventLogObserver`) and optional local requests (`monitoring.RequestObserver`) via bounded non-blocking queues to **OTLP/HTTP** (gzip JSON) and/or **NATS** (Core / JetStream). Defaults to `ip_mode: truncated` (IPv4 `/24`, IPv6 `/48`), requires file-based secrets (`*_file`), never re-exports cluster-replicated peer records, and exposes `schild_export_{sent,dropped,errors}_total` and `schild_export_queue_len` metrics. A reload takes over `export`: every record goes to the old or to the new target, and the old one gets what is queued for it, for at most 5 s.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { storage { … } }`):** `keep_raw_ips`, `keep_events`, `keep_summaries` (`14d`), `max_size` (`100MiB`). A length of time set there is fixed: the dashboard shows it (`fixed`) and answers 409 `config_limit` to a change. What is left out, or set to `dashboard`, can be changed there. `keep_raw_ips` and `keep_events` need a restart.
- **Config (Caddyfile, `schild { metrics [<listen>] }`).**
- **Config (Caddyfile, `schild { monitoring { … } }`; named `monitoring.*` here and in messages; `monitoring off` switches it off):** `host`, `mounts`, `interfaces`, `keep.*`, `websites.*`, `requests.*`. A change needs a restart: a reload with other settings is refused and names the keys. A build without the module counts nothing.
- **Config (Caddyfile, `schild { geo { … } }`):** `database_file`, `provider`, `token_file`, `database`, `auto_update_interval`.
- **Config (Caddyfile, `schild { export { … } }`):** `streams.*`, `ip_mode`, `queue_size`, `batch_size`, `flush_interval`, `otlp.*`, `nats.*`.
- **APIs:** Dashboard `/api/v0/monitoring/*`, `/api/v0/requests*`; Agent `/agent/v0/monitoring/*`, `/agent/v0/requests*`; Integration `/integration/v0/report`, `/breakdown`, `/realtime`.
- **Contracts:** [`contracts/storage-bounds.md`](../../contracts/storage-bounds.md), [`contracts/geo-map.schema.json`](../../contracts/geo-map.schema.json), `contract/monitoring/`, `contract/requests/`.

## 4. Invariants & Acceptance Criteria

- **AC-1:** `metrics.db` never grows unboundedly with traffic volume or high-cardinality paths/UAs (`TestMemoryFlatWithDistinctLongInputs`).
- **AC-2:** `schild preflight` and `schild run` refuse configurations whose combined storage budget exceeds the filesystem capacity.
- **AC-3:** No Prometheus metric label carries visitor IP, URL path, or User-Agent.

## 5. Known Gaps & Non-Goals

- Entry-page analytics (requires visitor sessions) and long-term 25-month daily rollups (`GET /history`) are not implemented.
- Open CC0 geo dataset build pipeline is not built yet (releases ship DB-IP Lite).

## 6. Code & Verification Map

- **Implementation:** `gateway/feature/monitoring/` and `monitoring/reqring/` (what the APIs and the disk budget read), `monitoring/config/` (the settings), `monitoring/internal/` and `monitoring/internal/request_ring/` (the two stores), `monitoring/internal/host_sampler/` (the measurement of the server), `monitoring/operating_system.go` (what `server_check/internal/for_monitoring.go` tells it of the server), `monitoring/caddymodule/` (Caddy module `schild.monitoring`), `gateway/feature/monitoring/{monitoring,shared_metrics,shared_request_ring}.go` (what others ask it, and what a group shares), `gateway/feature/monitoring/internal/for_hot_path.go` (what it learns of each request), `gateway/feature/monitoring/internal/for_cluster.go` and `monitoring/internal/metrics_exchange/` (how it gets to the other gateways), `gateway/feature/cluster/internal/{data,heads}.go` (when they ask for it), `gateway/internal/lib/uaclass/`, `gateway/feature/export/internal/` and `gateway/feature/export/internal/{export_record,sink}/` (what leaves the gateway; NATS and OTLP), `gateway/feature/export/{config,caddymodule}/` (its settings, and the Caddy module `schild.export`), `gateway/feature/events/observers.go` and `gateway/feature/monitoring/request_observer.go` (what the export gets), `gateway/feature/geo/`, `gateway/feature/geo/{config,caddymodule}/` (its settings, and the Caddy module `schild.geo`), `gateway/feature/geo/geo.go` (what the gate and the overview ask it), `gateway/feature/events/` with `internal/` (the queues, the summaries, the event of a request) and `stored_events/` (the queries), `gateway/feature/storage/` (`schild.db`, Caddy module `schild.storage`, which every build needs), `gateway/feature/storage/{diskbudget,retention}/`, `gateway/feature/metrics/` (the counters for Prometheus, Caddy module `schild.metrics`), `gateway/internal/lib/redact/`
- **Contracts:** `contract/monitoring/`, `contract/requests/`, `contract/storage/`, `contract/geo/`
- **Tests:** `gateway/feature/monitoring/{config,internal,internal/host_sampler,internal/request_ring,caddymodule}/*_test.go`, `gateway/feature/events/internal/*_test.go`, `gateway/feature/export/{config,caddymodule}/*_test.go`, `gateway/feature/export/internal/{,export_record/,sink/}*_test.go`, `gateway/feature/geo/{config,caddymodule,internal}/*_test.go`, `gateway/internal/core/{export_reload,geo_module,module_listeners_internal}_test.go`, `gateway/feature/storage/{diskbudget,internal}/*_test.go`
- **Related ADRs & RFCs:** [`ADR-0002`](../adr/0002-no-sync-storage-in-hot-path.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md), [`ADR-0011`](../adr/0011-forward-only-migrations-and-disk-budget.md), [`RFC-0145`](../rfcs/0145-event-export.md)

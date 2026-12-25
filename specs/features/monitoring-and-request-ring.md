---
id: FEAT-11
title: Traffic Monitoring, Request Ring, Geo & Disk Budget
domain: platform
status: live
updated: 2026-12-24
summary: Records fixed-size time-series metrics (metrics.db), a bounded local request ring (up to 14 days by default), local GeoIP enrichment, Prometheus metrics, and disk-fill projections.
---

# FEAT-11: Traffic Monitoring, Request Ring, Geo & Disk Budget

## 1. Purpose & Scope

Provides real-time and historical traffic/server visibility without external APM tools, visitor cookies, or unbounded disk growth.

## 2. Behavior & Rules

- **Fixed-size metric rings (`metrics.db`, layout 3, `gateway/internal/feature/monitoring/impl`):**
  - Records every request at its end, as a listener of the hot path (`impl/for_hot_path.go`; ~0.55 µs, 0 allocations on common path) into three fixed rings (`10 s`, `1 min`, `10 min` slots: defaults `2160 + 2880 + 2016`), plus 10-second `/proc` & `/sys` host metrics (CPU, RAM, disk, network, bounded socket sampling).
  - Tracks up to `monitoring.websites.max_tracked` websites individually (default `32`, configurable `1..4096`, overflow under `_other`). A website keeps its place through every reload, and one that is gone keeps it until the next start. A new website takes a free place, or counts under `_other` when none is left. Unique visitors use HyperLogLog (~±3.3% standard error) and 7-day in-memory Bloom filters. Top-K lists (`K = 64`) report maximum overcount `error` and truncate keys at 64 bytes.
  - File size stops growing once every ring slot is filled (`MetricsBoundBytes` formula: ~157 MiB with 0 websites, ~573 MiB worst-case with 32 websites).
- **Local request ring (`gateway/internal/feature/monitoring/impl/request_ring`):**
  - Stores individual requests (redacted real path, full IP, full User-Agent, status, latency, rules, geo) in bounded local segments (`monitoring.requests.max_size_mb`, `keep_hours` default `720` capped by `retention.raw_ip_days * 24` = **14 days / 336 h** by default).
  - Pins context around incidents for `min(events_days, raw_ip_days)` days.
- **Local GeoIP (`gateway/internal/feature/geo/impl`, Caddy module `schild.geo`):**
  - Default image embeds pinned DB-IP Lite (country + ASN, CC BY 4.0) with AS-org net-class heuristic (`hosting`, `education`, etc.).
  - Its settings lie in Caddy's JSON at `apps.schild.modules.geo`, not in `schild.yaml`.
  - Optional BYOK enrichment (`provider: ipinfo | maxmind`, `token_file` or `SCHILD_GEO_TOKEN`, `refresh_hours` = 24): downloads database locally over HTTPS with zero visitor data sent outbound.
  - A reload takes over `geo`. The updater of the new config waits until the one before has ended, and after a failed download a reload with the same `geo` settings tries no sooner than an hour after the failure. In a build without the module every address is unknown (`ZZ`, net class `unknown`, also for `100.64.0.0/10`).
- **Disk budget & fill projection (`gateway/internal/feature/storage/diskbudget`):**
  - Startup/preflight refuses if `retention.max_size_mb` (+10% + WALs) + `MetricsBoundBytes` + `monitoring.requests.max_size_mb` exceeds filesystem total capacity. Before a gateway runs, the factory of the module says what the monitoring may store (`monitoring.PlansStorage`), filled with the settings of the config; settings it cannot run with are refused.
  - Hourly runtime check raises `storage_budget` and `disk_fill_projection` (<14 days left) health hints.
- **Events and incidents (`gateway/internal/feature/events`, Caddy module `schild.events`):** The hot path decides whether a request writes an event, and the module makes it at the end of the request. Events and incidents go through bounded queues to `schild.db`, so no request waits for the disk; a full queue drops and counts (`schild_events_dropped_total`, `schild_incident_hits_dropped_total`). Every request counts in the hourly summaries. The queues outlive a reload. A build without the module writes nothing down, and a blocked request still gets a number on its page.
- **Prometheus listener (`metrics.listen`, default `127.0.0.1:9101`):** Serves `/metrics` (zero visitor-identifying labels), `/healthz`, and `/readyz`. The counters belong to the Caddy module `schild.metrics` and outlive a reload. A build without it answers `/metrics` with 404 and keeps the other two.
- **Optional external event/request export (`gateway/internal/feature/export/impl`, Caddy module `schild.export`, `RFC-0145`):** Off by default. Its settings lie in Caddy's JSON at `apps.schild.modules.export`, not in `schild.yaml`. A config the gateway makes itself, for a website added over `/api/v0/routes`, keeps them. Fans out locally written events (`events.EventLogObserver`) and optional local requests (`monitoring.RequestObserver`) via bounded non-blocking queues to **OTLP/HTTP** (gzip JSON) and/or **NATS** (Core / JetStream). Defaults to `ip_mode: truncated` (IPv4 `/24`, IPv6 `/48`), requires file-based secrets (`*_file`), never re-exports cluster-replicated peer records, and exposes `schild_export_{sent,dropped,errors}_total` and `schild_export_queue_len` metrics. A reload takes over `export`: every record goes to the old or to the new target, and the old one gets what is queued for it, for at most 5 s. A change of these settings leaves no entry in the audit log yet.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { storage { retention { … } } }`):** `raw_ip_days`, `events_days`, `summaries_days`, `max_size_mb`. A number of days set there is fixed: the dashboard shows it (`fixed`) and answers 409 `config_limit` to a change. What is left out, or set to `dashboard`, can be changed there. `raw_ip_days` and `events_days` need a restart.
- **Config (Caddyfile, `schild { metrics { … } }`):** `listen`.
- **Config (Caddy's JSON, `apps.schild.modules.monitoring`, not `schild.yaml`; named `monitoring.*` here and in messages):** `enabled`, `host`, `mounts`, `interfaces`, `keep.*`, `websites.*`, `requests.*`. A change needs a restart: a reload with other settings is refused and names the keys. A build without the module counts nothing.
- **Config (Caddy's JSON, `apps.schild.modules.geo`):** `db_path`, `provider`, `token_file`, `database`, `refresh_hours`.
- **Config (Caddy's JSON, `apps.schild.modules.export`):** `streams.*`, `ip_mode`, `queue_size`, `batch_size`, `flush_interval_ms`, `otlp.*`, `nats.*`.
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

- **Implementation:** `gateway/internal/feature/monitoring/` and `monitoring/reqring/` (what the APIs and the disk budget read), `monitoring/config/` (the settings), `monitoring/impl/` and `monitoring/impl/request_ring/` (the two stores), `monitoring/impl/host_sampler/` (the measurement of the server), `monitoring/operating_system.go` (what `servercheck/impl/for_monitoring.go` tells it of the server), `monitoring/caddymodule/` (Caddy module `schild.monitoring`), `gateway/internal/feature/monitoring/{monitoring,shared_metrics,shared_request_ring}.go` (what others ask it, and what a group shares), `gateway/internal/feature/monitoring/impl/for_hot_path.go` (what it learns of each request), `gateway/internal/feature/monitoring/impl/for_cluster.go` and `monitoring/impl/metrics_exchange/` (how it gets to the other gateways), `gateway/internal/feature/cluster/impl/{data,heads}.go` (when they ask for it), `gateway/internal/lib/uaclass/`, `gateway/internal/feature/export/impl/` and `gateway/internal/feature/export/impl/{export_record,sink}/` (what leaves the gateway; NATS and OTLP), `gateway/internal/feature/export/{config,caddymodule}/` (its settings, and the Caddy module `schild.export`), `gateway/internal/feature/events/observers.go` and `gateway/internal/feature/monitoring/request_observer.go` (what the export gets), `gateway/internal/feature/geo/`, `gateway/internal/feature/geo/{config,caddymodule}/` (its settings, and the Caddy module `schild.geo`), `gateway/internal/feature/geo/geo.go` (what the gate and the overview ask it), `gateway/internal/feature/events/` with `impl/` (the queues, the summaries, the event of a request) and `stored_events/` (the queries), `gateway/internal/feature/storage/` (`schild.db`, Caddy module `schild.storage`, which every build needs), `gateway/internal/feature/storage/{diskbudget,retention}/`, `gateway/internal/feature/metrics/` (the counters for Prometheus, Caddy module `schild.metrics`), `gateway/internal/lib/redact/`
- **Contracts:** `contract/monitoring/`, `contract/requests/`, `contract/storage/`, `contract/geo/`
- **Tests:** `gateway/internal/feature/monitoring/{config,impl,impl/host_sampler,impl/request_ring,caddymodule}/*_test.go`, `gateway/internal/feature/events/impl/*_test.go`, `gateway/internal/feature/export/{config,caddymodule}/*_test.go`, `gateway/internal/feature/export/impl/{,export_record/,sink/}*_test.go`, `gateway/internal/feature/geo/{config,caddymodule,impl}/*_test.go`, `gateway/internal/core/{export_reload,geo_module,module_listeners_internal}_test.go`, `gateway/internal/feature/storage/{diskbudget,impl}/*_test.go`
- **Related ADRs & RFCs:** [`ADR-0002`](../adr/0002-no-sync-storage-in-hot-path.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md), [`ADR-0011`](../adr/0011-forward-only-migrations-and-disk-budget.md), [`RFC-0145`](../rfcs/0145-event-export.md)

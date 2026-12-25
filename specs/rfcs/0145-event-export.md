---
id: RFC-0145
title: Non-Blocking OTLP/HTTP and NATS Event & Request Export
status: draft
tier: 2
area: gateway
issue: ""
pr: "#145"
updated: 2026-12-21
summary: Adds opt-in, non-blocking, cluster-safe export of local gateway security events and optional request records to OTLP/HTTP log receivers and NATS (Core & JetStream), configured in the block export of the global option schild.
---

# RFC-0145: Non-Blocking OTLP/HTTP and NATS Event & Request Export

## 1. Problem & Goal

Operators running central observability and alerting stacks (VictoriaLogs, Grafana Loki, OTel Collector, SIEMs, or NATS-backed pipelines) want Schild security events and optionally access records alongside Prometheus metrics. Today events stay in local SQLite (`events.db`) and request records in `reqring`, and the embedded Caddy runtime does not ship third-party log-writer plugins.

This RFC adds an optional, **off-by-default** `export:` subsystem (`gateway/internal/exporter/`) delivering local events and optional request records over vendor-neutral **OTLP/HTTP JSON (gzip)** and **NATS (Core & JetStream)** with zero impact on request handling or SQLite writes.

## 2. Scope & Non-Goals

- **In scope:**
  - `export:` configuration block in `contracts/config/schild.schema.json` and strict semantic validation in `contract/config/export.go` (file-based secrets only; no inline credentials or `Authorization`/`Cookie` headers).
  - Non-blocking `exporter.Dispatcher` hooked to `eventlog.OnWritten` (local batches only) and `reqring.OnLocal` (local requests only; peer-replicated cluster records are never re-exported).
  - `otlp` sink (gzip-compressed OTLP/HTTP `ExportLogsServiceRequest` JSON using Go stdlib only) and `nats` sink (Core NATS & optional JetStream via `nats.go` with async connect and file-based TLS/auth).
  - `ip_mode: truncated | full | none` (default `truncated`: IPv4 `/24`, IPv6 `/48`).
  - Prometheus metrics: `schild_export_{sent,dropped,errors}_total` and `schild_export_queue_len` labeled by `sink`.
- **Explicitly out of scope:**
  - Prometheus Remote Write push (handled externally via `vmagent` scraping `/metrics`).
  - OTLP/gRPC or protobuf dependencies.
  - Exporting `audit.db` entries (covered separately by `audit.stream`).

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/monitoring-and-request-ring.md` (`FEAT-11`)
- **Contracts / Schemas / OpenAPI:** `contracts/config/schild.schema.json`, `contract/config/export.go`
- **CLI / Config / UI:** Caddyfile, block `export` of the global option `schild` (`ip_mode`, `queue_size`, `batch_size`, `flush_interval_ms`, `streams.{events,requests}`, `otlp.*`, `nats.*`); operator documentation in `docs/gateway/02-betrieb.md` and `docs/gateway/03-cluster.md`.

## 4. Acceptance Criteria

- **AC-1:** Given no enabled sink under `export:`, when `schild` starts and serves traffic, then zero exporter workers start and zero outbound connections are made.
- **AC-2:** Given invalid URLs, inline credentials, `Authorization`/`Cookie` custom headers, conflicting auth fields, or an enabled sink with both `streams.events` and `streams.requests` disabled, when validated by `contract/config`, then validation rejects the config.
- **AC-3:** Given an enabled `otlp` sink, when local events or requests are emitted, then valid gzip-compressed OTLP/HTTP `ExportLogsServiceRequest` JSON batches are delivered with configured resource attributes, auth headers, and `ip_mode` masking (`truncated` masks IPv4 to `/24` and IPv6 to `/48`, `none` omits IP).
- **AC-4:** Given an enabled `nats` sink (Core or JetStream), when local events or requests are emitted, then JSON records publish to `<subject_prefix>.events.<short_type>` and `<subject_prefix>.requests` without blocking gateway startup when the broker is unreachable.
- **AC-5:** Given a slow or failing sink whose bounded queue fills, when events are written to `eventlog`, then overflow records drop cleanly without stalling HTTP requests or SQLite writes and `schild_export_dropped_total` / `schild_export_errors_total` increment.
- **AC-6:** Given a multi-node cluster, when peer events or requests are replicated via `eventlog.Ingest` / `reqring.AddForeign`, then those foreign records are never re-exported.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** Disabled by default; defaults to `ip_mode: truncated` (IPv4 `/24`, IPv6 `/48`); request stream omits query strings, cookies, and request bodies; all credentials are read from files (`*_file`) and never written to config or logs. Operator docs note that local retention and Art. 17 erasure do not reach copies already exported externally.
- **Hot-path impact:** Zero synchronous network I/O or SQLite work on the HTTP hot path (`ADR-0002`); `EmitEvents` and `EmitRequest` perform non-blocking bounded channel sends and drop on full queue.
- **Failure mode & rollback:** Unreachable sinks fail open (drop on full queue, increment error/drop metrics, retry asynchronously); removing or disabling `export:` reverts completely without data loss.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [x] Contract golden vectors (`mise run //contract:test:vectors`)
  - [x] Go unit + race tests (`go test -race -short ./contract/config/... ./gateway/internal/exporter/...`)
  - [ ] Full gateway CI suite (`go`, `go-race`, `go-vulnerabilities`)
- **Living Feature Spec(s) to update:** `specs/features/monitoring-and-request-ring.md` (`FEAT-11`)
- **German user docs to update:** `docs/gateway/02-betrieb.md`, `docs/gateway/03-cluster.md`
- **ADRs created or superseded:** `none` (follows `ADR-0002`, `ADR-0008`)

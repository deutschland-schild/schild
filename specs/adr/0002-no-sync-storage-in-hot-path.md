---
id: ADR-0002
title: Zero synchronous storage in the request hot path
scope: gateway
status: accepted
date: 2026-10-26
supersedes: ""
summary: Serving visitor HTTP requests must never write synchronously to SQLite; all events, incidents, and metrics flow asynchronously.
---

# ADR-0002: Zero synchronous storage in the request hot path

## Context

Schild runs inline in front of websites (Caddy ingress or reverse proxy) with embedded pure-Go SQLite (`modernc.org/sqlite`) for local state. Disk I/O, SQLite WAL checkpoints, or write lock contention during traffic spikes or attacks would directly stall visitor responses and turn logging into a denial-of-service vector.

## Decision

1. **No synchronous SQLite on visitor traffic:** `gateway/internal/gate` and every hot-path matcher (`allowlist`, `accesslock`, `crawlers`, `humancheck`, `behaviour`, `waf`, `waitpage`) read exclusively from immutable in-memory snapshots (`atomic.Pointer`) or bounded in-memory tables.
2. **Non-blocking background handoff:** Events, incidents, request-ring entries, and monitoring samples are sent non-blocking to background workers (`eventlog`, `store`, `reqring`, `monitoring`). If queues saturate under extreme load, drop counters increment (`schild_events_dropped_total`, `schild_incident_hits_dropped_total`) rather than blocking request handling.
3. **Zero external runtime dependencies:** No request waits on a cluster peer, external API, or remote DNS check during normal forwarding (even fcrDNS bot verification is strictly opt-in and off by default).

## Consequences

- **Positive:** Sub-millisecond gateway overhead (~0.4 ms clean GET) and predictable tail latency even during disk stalls or cluster partitions.
- **Trade-offs:** Under extreme sustained floods, observability events may be dropped or aggregated while protection continues uninterrupted.
- **Enforcement:** Hot-path architecture review, benchmarks (`BenchmarkCRSCleanGET`, `BenchmarkCaddyPath`), and memory/flood tests (`TestFloodBoundedMemory`, `TestMemoryFlatWithDistinctLongInputs`).

## Alternatives Considered

- **Synchronous SQLite writes with WAL mode:** Rejected because WAL checkpoints and fsyncs still introduce multi-millisecond p99 spikes and lock contention under concurrent attack bursts.
- **External Redis/Postgres dependency:** Rejected because Schild must run as a single self-contained static binary with zero operational dependencies.

## Notes

- **2026-12-24:** The code moved with [RFC-0174](../rfcs/0174-minimal-core-hot-path-module.md); the decision stands. `gateway/internal/gate` is `gateway/internal/feature/hot_path/impl/request_path`. The hot path asks each feature through its interface `CalledFromHotPath`. The background workers are `gateway/internal/feature/events`, `gateway/internal/feature/monitoring/impl` and its `request_ring`.

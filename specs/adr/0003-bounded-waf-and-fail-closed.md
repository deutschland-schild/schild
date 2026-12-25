---
id: ADR-0003
title: Bounded WAF work, pre-TLS connection limits, and fail-closed 503
scope: gateway
status: accepted
date: 2026-10-30
supersedes: ""
summary: Every request inspection resource is strictly bounded; timeouts and overload fail closed with 503 (never passing uninspected traffic), while fail-open exists only in proxy mode on connection refused.
---

# ADR-0003: Bounded WAF work, pre-TLS connection limits, and fail-closed 503

## Context

An attacker can send deeply nested JSON, huge request bodies, thousands of query arguments, slowloris streams, or ReDoS-heavy payloads to exhaust CPU or memory inside Coraza/Caddy. Failing open on timeout would allow an attacker to bypass the WAF at will by deliberately triggering a timeout.

## Decision

1. **Always-on hard limits:** Uninspectable requests are rejected unconditionally regardless of repository states: bodies over `hot_path.request_body_limit_bytes` (default 12.5 MiB) or `hot_path.raw_body_limit_bytes` (128 KiB) → `413`; compressed request bodies → `415`; >1,000 arguments, JSON depth >64, broken JSON, >32 KiB query, >100 headers, >64 KiB headers, >150 cookies → `400`; >40 KiB request target → `414`.
2. **Bounded WAF evaluation slots (`EvalLimits`):** Concurrent WAF phases are capped (`waf.max_concurrent_evals`, default `max(GOMAXPROCS, 2)`). Expensive phases (>64 args, >4 KiB target+Host, or >32 KiB text body) may use at most half the slots and 2 per client (4× for CGNAT/mobile), keeping fast lanes open for ordinary requests.
3. **Bounded body, waiting-request, and connection budgets:** `contract/bodylimit` derives memory-proportional caps (quarter of memory for `hot_path.requests.max_waiting` = 4,096 at 2 GiB and `hot_path.connections.max_open` = 8,192 at 2 GiB), spools bodies >128 KiB to `<storage.path>/tmp`, aborts stalled bodies below min rate (`400`), and enforces pre-TLS connection limits in `gateway/internal/hotpath/connlimit` (evicting idle >5 s connections before dropping).
4. **Fail closed on timeout/panic/overload:** Exceeding `waf.eval_timeout_ms`, exhausting slots (`waf_busy`), body overload (`body_busy`), or a WAF panic returns `503` (serving the pre-rendered waiting page for document navigations when `hot_path.waiting_page` is true) — never forwarding uninspected traffic.
5. **Fail-open only in proxy mode on `ECONNREFUSED`:** When running behind a front proxy (`schild front`, nginx, Caddy), fail-open applies **only** when Schild refuses the connection (process down) and **never** while an access lock is active or unreadable (`<storage>/access/active.json`). Standalone ingress mode has no fail-open.

## Consequences

- **Positive:** Attackers cannot bypass WAF inspection via timeouts or crash a 2 GiB container via memory exhaustion; benign traffic retains dedicated evaluation slots.
- **Trade-offs:** Unusual legitimate applications (large raw `PUT` uploads, compressed request bodies, huge forms) require explicit config adjustments (`hot_path.raw_body_limit_bytes`, `hot_path.request_body_limit_bytes`).
- **Enforcement:** `contract/bodylimit` + `contract/waitingpage` golden vectors, `gateway/internal/gate` (`TestHardLimitsInEveryMode`, `TestTimeoutNeverPasses`, `TestPanicFailsClosed`, `bodyguard_test.go`), `gateway/internal/hotpath/failopen` (`TestFailOpenOnlyOnRefused`), `gateway/internal/hotpath/connlimit`.

## Alternatives Considered

- **Fail-open on WAF timeout:** Rejected because attackers can trivially induce timeouts to bypass inspection.
- **Unbounded goroutines per request:** Rejected because concurrent large-body Coraza evaluations cause OOM kills on small VPS instances.

## Notes

- **2026-12-24:** The code moved with [RFC-0174](../rfcs/0174-minimal-core-hot-path-module.md); the decision stands. The tests of `gateway/internal/gate` are in `gateway/internal/feature/hot_path/impl/request_path`, the hard limits in `gateway/internal/feature/hot_path/hard_limits`, the evaluation slots in `gateway/internal/feature/waf/impl/request_inspection`, the connection limits in `gateway/internal/feature/hot_path/impl/admission/connlimit`, and the fail-open front in `gateway/internal/host/failopen`.

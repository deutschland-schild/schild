---
id: FEAT-03
title: Hard Limits, Resource Bounds & Waiting Page
domain: core
status: live
updated: 2026-12-24
summary: Enforces unconditional request/body/connection limits, bounded WAF concurrency slots, memory-pressure protection, and a pre-rendered fail-closed 503 waiting page.
---

# FEAT-03: Hard Limits, Resource Bounds & Waiting Page

## 1. Purpose & Scope

Protects the gateway and backend applications from resource exhaustion (body floods, slowloris, deeply nested JSON, ReDoS payloads, memory spikes) and ensures overloaded human navigations receive a calm, retryable waiting page instead of an uninspected pass or opaque error.

## 2. Behavior & Rules

- **Always-on request shape limits (reject regardless of repository states).** They belong to the module `schild.hot_path` and hold in a build without `schild.waf` too:
  - Body > `hot_path.request_body_limit_bytes` (default `12.5 MiB`) or raw non-text/non-multipart body > `hot_path.raw_body_limit_bytes` (`128 KiB`) → `413`.
  - Compressed request body (`Content-Encoding` != identity) → `415`.
  - >1,000 arguments, JSON depth >64, broken JSON, >32 KiB query, >100 header values, >64 KiB headers, >150 cookies → `400`.
  - Path + query >40 KiB → `414`.
- **WAF concurrency & cost slots (`EvalLimits`, of the module `schild.waf`):**
  - Total slots = `waf.max_concurrent_evals` (default `max(GOMAXPROCS, 2)`), queue wait `waf.queue_wait_ms` (default `100 ms`).
  - Expensive phases (>64 args, >4 KiB target+Host, >32 KiB text body) use at most half the slots and 2 per client (4× for CGNAT/mobile), plus a memory budget (~96 KiB/arg, half of `GOMEMLIMIT`).
  - Timeout (`waf.eval_timeout_ms`, default `1000 ms`, plus 4 ms/KiB text body up to 10 s) cancels Coraza between rules and returns `503` — never passes uninspected.
- **Body, waiting-request & connection budgets (`contract/bodylimit`):**
  - Bodies >128 KiB spool to `<storage.path>/tmp`; stalled bodies below minimum rate abort with `400`.
  - Memory-derived defaults: `hot_path.requests.max_waiting` = quarter of memory at 128 KiB (`4096` at 2 GiB); `hot_path.connections.max_open` = quarter of memory at 64 KiB (`8192` at 2 GiB).
  - Pre-TLS connection limits (`gateway/internal/feature/hot_path/impl/admission/connlimit`): evicts oldest idle (>5 s) connection before closing new connections.
  - `GOMEMLIMIT` auto-set at startup to `min(80% total, total - 256 MiB)` (half below 512 MiB) unless explicitly set in env.
- **Calm waiting page (`hot_path.waiting_page`, default `true`):**
  - Served on `503` caused by `waf_busy`, `waf_timeout`, or `body_busy` for document navigations (`GET`/`HEAD`/`POST` with `Sec-Fetch-Dest: document` or `Accept` preferring HTML).
  - Pre-rendered in memory at startup; returns `503`, jittered `Retry-After` (`5–8 s`), `Schild-Waiting: 1` (stripped from upstream answers), meta refresh + CSS countdown (no refresh on `POST`), German/English by `Accept-Language`, no incident number. Non-document requests get `503` RFC 9457 problem details (`code: waiting`).

## 3. Interfaces & Configuration

- **Config (`schild { hot_path { … } }` and `schild { waf { … } }` in the Caddyfile):** `hot_path.request_body_limit_bytes`, `hot_path.raw_body_limit_bytes`, `waf.eval_timeout_ms`, `waf.max_concurrent_evals`, `waf.queue_wait_ms`, `hot_path.body.*`, `hot_path.requests.*`, `hot_path.connections.*`, `hot_path.waiting_page`. A reload that changes a limit is refused and names it (`hot_path.body.max_per_client`); `hot_path.waiting_page` changes with a reload.
- **CLI:** `schild logcheck` (dry-checks existing web server access logs against hard limits before install).
- **Contracts:** [`contracts/body-limits.md`](../../contracts/body-limits.md), [`contracts/waiting-page.md`](../../contracts/waiting-page.md).

## 4. Invariants & Acceptance Criteria

- **AC-1:** Uninspectable payloads (compressed body, >1,000 args, depth >64, broken JSON, oversized body) are rejected even when all rule repositories are `detect` or `off`.
- **AC-2:** WAF timeouts, slot exhaustion, and panics fail closed with `503` and never forward the request to the backend.
- **AC-3:** Waiting-page responses never run WAF, never create an incident, and strip any upstream `Schild-Waiting` header.

## 5. Known Gaps & Non-Goals

- Interactive fair-queue waiting room with signed queue tickets and admission rates (step 2 of the waiting-room concept) is not built.
- Per-website waiting-page copy/image customization and per-path upstream timeout policies are not built.

## 6. Code & Verification Map

- **Implementation:** `gateway/internal/feature/hot_path/hard_limits/` (what no request may be over), `gateway/internal/feature/hot_path/impl/{request_limits,connection_limits,memory_watch,body_memory}.go` (the limits from the config and the memory), `gateway/internal/feature/hot_path/impl/admission/` (the count of requests and bodies, the guard of a body), `gateway/internal/feature/hot_path/impl/request_path/admission_answers.go`, `gateway/internal/feature/waf/impl/request_inspection/{evaluation_slots,evaluation_cost}.go` (the slots of the rules), `gateway/internal/feature/waf/impl/evaluation_limits.go`, `gateway/internal/feature/hot_path/impl/admission/connlimit/`, `gateway/internal/feature/hot_path/impl/admission/waitpage/`, `gateway/internal/feature/hot_path/impl/admission/memlimit/`, `gateway/internal/host/logcheck/`
- **Contracts:** `contract/bodylimit/`, `contract/waitingpage/`
- **Tests:** `gateway/internal/feature/hot_path/impl/*_test.go`, `gateway/internal/feature/hot_path/impl/request_path/{bodyguard,bodywait,cost,requestwait,waiting,argslimit}_test.go`, `gateway/internal/feature/waf/impl/request_inspection/*_test.go`, `gateway/internal/feature/hot_path/impl/admission/*_test.go`, `gateway/internal/feature/hot_path/impl/admission/connlimit/*_test.go`
- **Related ADRs:** [`ADR-0002`](../adr/0002-no-sync-storage-in-hot-path.md), [`ADR-0003`](../adr/0003-bounded-waf-and-fail-closed.md)

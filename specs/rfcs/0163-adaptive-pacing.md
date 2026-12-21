---
id: RFC-0163
title: Adaptive Pacing and Opaque Responses against AI Pentest Agents
status: draft
tier: 3
area: gateway
issue: ""
pr: "#163"
updated: 2026-12-21
summary: Adds slow behavioural windows with same-rule counting, resource-bounded per-client pacing (concurrency cap plus capped jittered delays), and opaque repeat responses to disrupt adaptive LLM pentest loops without risking gateway self-DoS.
---

# RFC-0163: Adaptive Pacing and Opaque Responses against AI Pentest Agents

## 1. Problem & Goal

Schild's current behavioural scenarios (`FEAT-05`) are tuned for high-rate scanners (`waf_repeat`: 2 distinct rule IDs in 60 s; `path_probing`: 20 distinct 404/403 paths in 60 s). Autonomous multi-agent AI pentest tools such as `openhackai/openhack` bypass these controls in three ways:

1. **Slow cadence & same-rule iteration:** LLM inference spaces requests 5–60 s apart, staying beneath 60 s windows, and `waf_repeat` currently counts only *distinct* rule IDs (`distinct[int]` in `gateway/internal/behaviour/engine.go`), so repeating ten mutations against the same CRS rule never triggers a block.
2. **High-information WAF oracle:** Every block immediately returns `403`/`429` with `X-Schild-Incident`, `Retry-After`, exact pause end time, and RFC 9457 JSON (`gateway/internal/blockpage/blockpage.go`), giving adaptive LLM loops clean binary feedback for iterative bypass generation (identified in `docs/concept/17-forschung-waf-und-ki-angriffe.md`, Recommendation 1).
3. **Zero server-side friction below hard blocks:** Even `account_slowdown` returns `429` immediately, `cgnat`/`mobile`/`tor` addresses are never hard-blocked, and browser PoW (`FEAT-08`) does not cover `POST`/API/`curl` calls.

This RFC complements versioned Presets & Livepatches (which close known stack attack surface first) by adding slow behavioural windows, resource-bounded pacing, and opaque repeat responses to slow and blind adaptive probing on remaining public/custom endpoints.

## 2. Scope & Non-Goals

- **In scope:**
  - **Stage 1:** Evaluate existing `slow_count` / `slow_window_s` schema fields for `waf_repeat` (including same-rule repeats) and `path_probing` within bounded `CapacityClients` memory.
  - **Stage 2:** Resource-bounded **Smart Pacing** for locally flagged clients: per-client concurrency cap (`max_concurrency: 1`, `SharedFactor = 4` for `cgnat`/`mobile`) plus progressive, uniformly jittered delays in a strictly capped slot pool (fail-fast when full, Coraza transaction closed before waiting).
  - **Stage 3:** **Opaque repeat responses** (`opaque_on_repeat: off | machines | all`) omitting `X-Schild-Incident`, `Retry-After`, and RFC 9457 block reasons on repeat non-browser probes while keeping full local logs and normal first-hit browser UX.
- **Explicitly out of scope:**
  - Unbounded request-holding tarpits (`time.Sleep` without slot caps or transaction release).
  - Third-party CAPTCHAs / Turnstile (`ADR-0017`) or interactive browser puzzle games.
  - Active prompt injection / hack-back responses in production gateways.
  - Inline LLM request classification or replacing application-level authorization checks (IDOR / business logic).

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):**
  - `specs/features/behaviour-and-rate-limits.md` (`FEAT-05`)
  - `specs/features/hard-limits-and-waiting-page.md` (`FEAT-03`)
  - `specs/features/browser-check.md` (`FEAT-08`, optional Stage 3 trigger)
- **Contracts / Schemas / OpenAPI:**
  - Extend `contracts/config/schild.schema.json` (`behaviour.pacing`) and golden vectors (`config-schild`).
  - Update `contracts/api/client-dashboard.openapi.yaml` for slow-window thresholds and pacing controls.
- **Component 1 — Slow windows (`gateway/internal/behaviour/engine.go`):**
  - `waf_repeat`: keep fast window (2 distinct rules in 60 s across >= 2 requests) and add slow window default `5` blocking-intent WAF hits in `1800 s` (30 min), **counting repeats of the same rule ID**.
  - `path_probing`: keep fast window (20 distinct 404/403 paths in 60 s) and add slow window default `50` distinct 404/403 paths in `1800 s` (probe paths keep 5x weight).
  - Synchronizes across cluster nodes via existing `gateway/internal/behaviour/shared.go`.
- **Component 2 — Resource-bounded Smart Pacing (`gateway/internal/gate/`):**
  - Local in-memory pacing state per client key (`IPv4 /32`, `IPv6 /64`, decays after 15 min without hits), triggered from the 2nd WAF hit in the slow window, 50 % of slow `path_probing`, or scenario hits on `cgnat`/`mobile`/`tor`. Unflagged clients pay `0 ms`.
  - **Concurrency cap:** Flagged client keys may hold at most `max_concurrency` (`1`; `4` for `cgnat`/`mobile`) in-flight request in the gate; excess concurrent requests fail immediately without WAF work (`429`; `503` waiting page/problem for shared networks).
  - **Progressive jittered delay (on stopped/probing responses only):** Stage 0 (0–1 hits): `0 ms`; Stage 1 (2 hits): `1–3 s`; Stage 2 (3–4 hits): `4–8 s`; Stage 3 (>= 5 hits / active block / shared-net trigger): `8–15 s` (`max_delay_ms: 15000`, hard ceiling `30000`).
  - **Slot pool invariants:** Coraza transaction (`tx.Close()`) and body spool files MUST close before waiting; max `1` delay slot per client key and max `max_slots` gateway-wide (`clamp(max_waiting / 16, 32, 512)`, `256` at 2 GiB); overflow fails fast without waiting; `r.Context().Done()` cancels immediately.
  - Allowlisted IPs, `TrustedProxy`, released clients, and verified good bots are exempt. Clean forwarded page loads on `cgnat`/`mobile` are never artificially delayed.
- **Component 3 — Opaque repeat responses (`gateway/internal/blockpage/`):**
  - First browser hit (`Sec-Fetch-Mode: navigate` or `Accept: text/html`) keeps the calm block page with incident ID.
  - Repeat non-browser hits at pacing stage >= 2 (`opaque_on_repeat: machines`) receive a uniform `403` with minimal neutral body and no `X-Schild-Incident`, no `Retry-After`, and no RFC 9457 `blocked`/`paused` detail. Local event logs and dashboard keep full diagnostics.
- **CLI / Config / UI (`schild.yaml`):**

```yaml
behaviour:
  scenarios:
    waf_repeat:
      mode: block
      thresholds:
        count: 2
        window_s: 60
        slow_count: 5
        slow_window_s: 1800
    path_probing:
      mode: block
      thresholds:
        count: 20
        window_s: 60
        slow_count: 50
        slow_window_s: 1800
  pacing:
    mode: off                     # off | observe | enforce
    max_concurrency: 1            # concurrent requests per flagged client (cgnat/mobile: *4)
    max_delay_ms: 15000           # hard cap per response (0..30000)
    max_slots: 0                  # 0 = derived from memory (32..512)
    during_learning: false        # true: enforce pacing during the 14-day learning period
    opaque_on_repeat: machines    # off | machines | all
```

- **Open decisions for review:**
  1. Ship Stage 1 (slow windows) first and Stage 2 pacing initially as `off`/`observe` until test-lab validation (recommended: yes).
  2. Keep `during_learning: false` by default to preserve the 14-day observe-only promise (recommended: yes).
  3. Delay only stopped/probing responses on `cgnat`/`mobile`, never clean forwarded pages (recommended: yes).
  4. Use uniform `403` in opaque mode rather than configurable `404` faking (recommended: `403`).
  5. Allow slow `waf_repeat` hits to trigger `humancheck` in `findings` mode in Stage 3 (recommended: optional after measurement).

## 4. Acceptance Criteria

Each criterion maps 1:1 to automated tests in the implementation PR.

- **AC-1:** (Slow same-rule escalation) Given `waf_repeat` with `slow_count: 5, slow_window_s: 1800`, when a client sends 5 requests spaced 90 s apart hitting the *same* blocking-intent CRS rule ID, then `waf_repeat` triggers on the 5th request.
- **AC-2:** (Concurrency cap against fan-out) Given a flagged client key with `max_concurrency: 1`, when 20 concurrent requests arrive from that IP, then at most 1 executes in the gate and 19 are rejected immediately with `429` without WAF evaluation, holding at most 1 delay slot.
- **AC-3:** (Delay pool cap & zero self-DoS) Given 2,000 distinct flagged IPs hitting pacing simultaneously in a 2 GiB container, when measured under load, then active delay slots never exceed `max_slots`, memory stays within `FEAT-03` / `ADR-0003` bounds, overflow requests fail fast without sleeping, and clean-traffic p99 latency regresses by less than 10 %.
- **AC-4:** (Transaction release & disconnect cancellation) Given a delayed WAF-blocked request, when entering the delay wait, then `tx.Close()` and body spool release have already completed; when the client disconnects after 50 ms, then the delay slot is freed within 100 ms with zero goroutine leaks.
- **AC-5:** (CGNAT/mobile/Tor safety) Given 1 attacker and 100 clean users behind a single `cgnat` address, when the attacker triggers `waf_repeat` or `path_probing`, then `0` hard blocks occur and clean forwarded page loads experience `0 ms` artificial delay.
- **AC-6:** (Opaque repeat responses) Given `opaque_on_repeat: machines`, when a `curl` client triggers repeat WAF blocks at pacing stage >= 2, then the HTTP response returns `403` without `X-Schild-Incident`, `Retry-After`, or RFC 9457 block reason while the local event log and dashboard record the full incident and rule IDs; a first-hit browser navigation still receives the calm block page with incident ID.
- **AC-7:** (Observe mode & metrics) Given gateway `observe` mode (`profile: test`) or `pacing.mode: observe`, when pacing triggers fire, then zero delays or concurrency rejections are enforced and Prometheus exports `schild_pacing_delayed_total{stage}`, `schild_pacing_slots_active`, `schild_pacing_overflow_total{scope}`, `schild_pacing_concurrency_rejected_total`, and `schild_opaque_responses_total` with zero visitor data in labels.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** All pacing states and slow-window counters remain strictly local in bounded memory (`ADR-0008`); nothing leaves the server and no visitor identifiers appear in metrics.
- **Hot-path impact:** Zero synchronous SQLite writes (`ADR-0002`). Clean requests perform one O(1) in-memory map lookup (`CapacityClients`) and incur 0 ms delay. Delay slots live outside Coraza transactions and backend connections (`ADR-0003`).
- **Failure mode & rollback:** Delay pool exhaustion fails fast (immediate response without waiting). Every control (`pacing.mode: off`, `opaque_on_repeat: off`, threshold reset) disables immediately without restart or Caddyfile changes.
- **Threat model (required for Tier 3):**
  - *Self-DoS via delay-slot exhaustion (Slowloris amplification):* Mitigated by strict `max_slots` global cap (derived from container memory), max `1` slot per client key, fail-fast overflow, `tx.Close()` before sleeping, and immediate `r.Context().Done()` cancellation.
  - *Upstream proxy / CDN timeout cascade:* A reverse proxy ahead of Schild with short upstream timeouts could emit `504` on long delays. Mitigated by hard schema ceiling `max_delay_ms <= 30000` (default `15000`), disabling pacing on `TrustedProxy` fallbacks, and documenting `max_delay_ms` tuning alongside `trusted_proxies`.
  - *Collateral impact on shared NAT / CGNAT:* Mitigated by `0 ms` on first hit, `SharedFactor = 4` on `max_concurrency`, never delaying clean forwarded traffic on `cgnat`/`mobile`/`tor`, allowlist exemptions, and one-click dashboard Release resetting pacing state immediately.
  - *Distributed single-request IP rotation (residential proxies):* Residual risk explicitly accepted for per-IP pacing; mitigated orthogonally by target-based detectors (`behaviour.distributed`) and versioned stack hardening (Presets & Livepatches RFC).

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`make contracts-test` — `config-schild` slow-window and pacing schema/semantic checks)
  - [ ] Go unit + race tests (`make test`, `make gateway-race` — `synctest` timer tests for jittered delays, slot-pool overflow, disconnect cleanup, same-rule slow window)
  - [ ] Dashboard checks / Playwright E2E (`cd dashboard && pnpm check`)
  - [ ] System / load test (`tests/testlab/` & `tests/adversaries/` — slow AI agent simulation, 2,000-IP delay-pool flood in 2 GiB container, CGNAT collateral test, 7-day benign replay < 0.1 % FP)
- **Living Feature Spec(s) to update:** `specs/features/behaviour-and-rate-limits.md`, `specs/features/hard-limits-and-waiting-page.md`
- **German user docs to update:** `docs/gateway/01-funktionen.md`, `docs/gateway/02-betrieb.md`
- **ADRs created or superseded:** New ADR planned in implementation PR (bounded delay-slot isolation outside WAF transactions, extending `ADR-0003`)

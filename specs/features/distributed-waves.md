---
id: FEAT-06
title: Distributed Attack Wave Detection & Response
domain: protection
status: live
updated: 2026-12-24
summary: Detects IP-rotating botnet and residential-proxy attacks across five wave detectors and responds per route, account, or request shape without address bans.
---

# FEAT-06: Distributed Attack Wave Detection & Response

## 1. Purpose & Scope

Residential-proxy botnets rotate IP addresses and User-Agents on every request, defeating per-IP counters. Distributed wave detection aggregates signals by target route, target account, request shape, and client fingerprint, applying time-boxed non-IP mitigations.

## 2. Behavior & Rules

- **Five detectors (all default to `detect`; thresholds editable in dashboard under *Regeln › Szenarien und Limits › Wellen*):**
  1. `route_wave`: ≥30 failed logins/min on a route, ≥5× its learned baseline, ≥70% failure or first-seen sender share (2-generation daily Bloom filter), from ≥3 distinct senders.
  2. `account_wave`: ≥10 failures on one keyed-hash account name from ≥3 senders within 10 min.
  3. `shape_wave`: same `request_sig` hitting blocking-intent WAF rules from ≥20 senders within 1 min.
  4. `fingerprint_cluster`: ≥20 senders with ≥3 distinct User-Agents sharing one fingerprint among failed logins in 5 min.
  5. `inconsistency`: ≥20 failed logins with contradicting headers (≥50% of failures in 5 min, ≥3 senders).
- **Fingerprints:** Uses JA4 only when supplied in `ja4_header` of `behaviour { distributed { … } }` by a trusted proxy; otherwise falls back to a low-entropy header-set hash (12-hex local ID, keyed per process, discarded after the window).
- **Time-boxed responses (active only after 14-day learning period, never in `profile: test`):**
  - `route_tighten` (20 min, max `max_duration` = 2 h): unsafe methods (`POST`, etc.) without a learned app session cookie share a strict 10/min limit (`429`); GET forms and session-cookie holders pass.
  - `account_slowdown`: attempts without a session cookie targeting the attacked account delay 5 s doubling up to `max` (default 60 s, hard cap 5 min); valid session-cookie logins reset the slowdown.
  - `shape_block`: blocks matching WAF attack shapes (`403`, one incident per wave, counted under `BlockedWAF`).
  - **Browser-check trigger:** the contract of [`FEAT-08`](browser-check.md) has the input `DistributedWave`, which triggers the browser PoW interstitial on navigations. The gateway does not set it yet (section 5).
- **No address bans:** Wave responses treat CGNAT/mobile/Tor identically to residential IPs because no IP address is banned; allowlisted senders always pass.
- **Cluster coordination:** Waves and manual *Beenden* actions synchronize across cluster peers.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { behaviour { … } }`):** `distributed { learning, routes, detector <id> { mode, count, window, factor }, route_tighten { duration, max_duration, limit_per_minute }, account_slowdown { start, max }, ja4_header }`. The modes are `off`, `detect` and `block`: `block` answers with the response of the detector.
- **APIs:** Dashboard wave list & end endpoints (`/api/v0/behaviour/waves*`); events `schild.distributed.detected.v1`, `schild.distributed.ended.v1` (carry no IP, username, or account key).
- **Contracts:** [`contracts/events.schema.json`](../../contracts/events.schema.json).

## 4. Invariants & Acceptance Criteria

- **AC-1:** Wave events contain zero visitor IP addresses, plain usernames, or account keys.
- **AC-2:** 1,000,000 rotating senders and fingerprints remain within fixed table bounds (`TestDistributedFloodBounded`).
- **AC-3:** Logged-in visitors carrying a learned session cookie are never slowed or tightened by `route_tighten` or `account_slowdown`.

## 5. Known Gaps & Non-Goals

- An active wave does not trigger the browser check: the hot path does not tell the check about it (RFC-0153, "Older bugs").
- In-process TLS ClientHello JA4 extraction from embedded Caddy is not implemented yet; without an upstream proxy header, `fingerprint_cluster` relies on the low-entropy header set (Go `net/http` does not preserve header order).

## 6. Code & Verification Map

- **Implementation:** `gateway/feature/behaviour/internal/behaviour_engine/{distributed,distributed_waves,shared_dist}.go` (module `schild.behaviour`), `gateway/feature/behaviour/internal/{called_from_hot_path,fingerprint,login_form}.go` (fingerprint, shape and user name of a request)
- **Contracts:** `contract/events/`, `contract/config/`
- **Tests:** `gateway/feature/behaviour/internal/behaviour_engine/distributed_test.go`, `gateway/feature/behaviour/test/behaviour_module_test.go`
- **Related ADRs:** [`ADR-0002`](../adr/0002-no-sync-storage-in-hot-path.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md)

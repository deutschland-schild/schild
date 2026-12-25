---
id: FEAT-08
title: Browser Verification & Under Attack Mode
domain: protection
status: partial
updated: 2026-12-24
summary: Serves a local, privacy-preserving SHA-256 proof-of-work interstitial ("Kurze Prüfung") and time-bounded Under Attack mode per website with zero third-party services or visitor tracking IDs.
---

# FEAT-08: Browser Verification & Under Attack Mode

## 1. Purpose & Scope

Raises the computational cost of automated scraping and distributed attacks on HTML page navigations without third-party CAPTCHAs, device fingerprinting, or persistent visitor identifiers.

## 2. Behavior & Rules

- **Per-website policy (`contract/humancheck`, stored in `schild.db` under `human_check_v1`):**
  - `mode`: `off` (default) | `findings` (challenges on CGNAT/mobile/Tor scenario hits or `aggressive_crawl`) | `always`.
  - `under_attack`: `{ scope: off | admin | all, until: RFC3339 }` — `until` is mandatory and capped at ≤24 h (never indefinite).
  - `except`: up to 16 plain path prefixes never challenged; `clearance_ttl_s` (`60..3600`, default `1800` = 30 min); `difficulty` (`1000..250000`, default `50000`).
- **Decision order (`Decide`):**
  1. Only `GET`/`HEAD` navigations (`Sec-Fetch-Mode: navigate` or `Accept` containing `text/html`). APIs, `POST`, XHR/fetch, and static assets always pass.
  2. Built-in bypass paths (`/.well-known/*`, `/robots.txt`, `/favicon.ico`), allowlisted IPs, verified good bots (`search_engine`, `monitoring`, `preview_social`, `feed_reader`), and `policy.except` paths always pass.
  3. Valid PoW clearance cookie (`__Host-schild_clr`, `kind=pow`, HMAC-bound to host, IPv4 `/24` or IPv6 `/56`, UA hash, and minute-rounded expiry; zero random visitor ID) passes.
  4. Active `under_attack` (`all` or matching admin/login routes) challenges and rejects `nojs` cookies/submits (`403`).
  5. Outside `under_attack`, valid `nojs` clearance passes; otherwise triggers on active `distributed_wave` (even when `mode: off`), `mode: always`, or `mode: findings` signals. The gateway does not report every signal yet (section 5).
- **Endpoints & interstitial:** Per-instance random prefix `/_s-<8 base32>/` (`POST {prefix}verify` for PoW, `POST {prefix}continue` with 2 s minimum token age for no-JS fallback outside `under_attack`). Interstitial returns `403`, `Cache-Control: no-store`, `X-Robots-Tag: noindex`, strict SHA-256 script CSP, and redirects `303` to the signed `payload.ret` (ignoring any untrusted `return` field). Counted under `monitoring.Challenged`.
- **Fail-open on internal errors:** Any key/storage error skips the interstitial so legitimate visitors are never locked out.

## 3. Interfaces & Configuration

- **APIs:** Dashboard `GET/PUT/DELETE /api/v0/websites/{website}/human-check`.
- **Contracts:** [`contracts/human-check.md`](../../contracts/human-check.md), [`contracts/human-check.schema.json`](../../contracts/human-check.schema.json).

## 4. Invariants & Acceptance Criteria

- **AC-1:** Non-navigation requests (`POST`, JSON APIs, assets) and built-in bypass paths are never challenged.
- **AC-2:** Verified good bots (`Googlebot` from verified range) pass even in `mode: always`, while spoofed bots are challenged (`TestHumanCheckGoodBotBypassAndChallengedCounter`).
- **AC-3:** Clearance cookies contain zero random visitor IDs and cannot be replayed across hosts or IP prefixes.
- **AC-4:** Interstitial responses increment `monitoring.Challenged` and never inflate `BlockedBehaviour`.

## 5. Known Gaps & Non-Goals

- The triggers `distributed_wave` and `aggressive_crawl` never fire: the hot path does not tell the check about either. Whether they should is open (RFC-0153, "Older bugs").
- Passive stage-0 `human_score` (`TX:human_score`) is not implemented.
- Agent API, Integration API, and declarative configuration in the Caddyfile for `human-check` are not built yet (Dashboard API only).
- Prefix rotation CLI/UI is not exposed yet (`PrevPrefix` field exists internally).

## 6. Code & Verification Map

- **Implementation:** `gateway/internal/feature/humancheck/impl/` (the Caddy module `schild.humancheck`; a build without it has no browser check; `for_dashboard_api.go` has the endpoints, `for_cluster.go` what the group shares), `gateway/internal/feature/humancheck/called_from_hot_path.go` (what the hot path asks it; `impl/interstitial_page/` has the page)
- **Contracts:** `contract/humancheck/`, `contracts/vectors/human-check/`
- **Tests:** `gateway/internal/feature/humancheck/impl/*_test.go`, `gateway/internal/feature/humancheck/impl/interstitial_page/*_test.go`, `gateway/internal/feature/hot_path/impl/request_path/humancheck_test.go`, `gateway/internal/feature/humancheck/test/humancheck_test.go`
- **Related ADRs:** [`ADR-0001`](../adr/0001-contracts-first-dual-crosscheck.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md), [`ADR-0017`](../adr/0017-stateless-browser-check-without-third-parties.md)

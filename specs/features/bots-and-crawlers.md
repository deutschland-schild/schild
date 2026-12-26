---
id: FEAT-07
title: Bot Classification, Verification & Crawler Control
domain: protection
status: partial
updated: 2026-12-24
summary: Classifies bots from an embedded catalogue across 11 categories, verifies published IP ranges (and opt-in fcrDNS), detects impersonators, and enforces per-website allow/block crawler policies.
---

# FEAT-07: Bot Classification, Verification & Crawler Control

## 1. Purpose & Scope

Gives website operators visibility and deterministic per-website control over search engines, AI training scrapers, AI search/assistants, preview bots, monitoring probes, and spoofed bot impersonators.

## 2. Behavior & Rules

- **Bot catalogue (`gateway/feature/bots/internal/catalogue.json`):** Embedded catalogue covering 11 named bot categories (`search_engine`, `ai_training`, `ai_search`, `ai_assistant`, `preview_social`, `feed_reader`, `monitoring`, `seo_tool`, `archive_research`, `security_scanner`, `tool_library`) plus 2 unmatched classes (`likely_automated`, `likely_browser`). Single-pass UA classification over the first 512 bytes with a 4,096-slot hash cache (zero allocations on cache hit).
- **Verification:**
  - **Published IP ranges:** Shipped snapshot plus automatic daily HTTPS fetches (`bots.ranges_fetch`, default `true`; no visitor data sent; failed fetches keep the last good list; snapshot turns `unknown_stale` after 30 days if never refreshed).
  - **Optional fcrDNS:** `bots.verify.fcrdns` (default `false`; opt-in because reverse DNS sends visitor IPs to the configured resolver).
  - Verification outcomes: `verified`, `mismatch` (proven impersonator), `claimed` (the operator of the bot publishes nothing, or the check is off), `unknown_stale`.
- **Per-website crawler policy (`contract/crawlers`, `gateway/feature/crawlers`):**
  - Operators configure allow/block rules per category, per specific bot name, presets (e.g. `block_ai_training`), and impersonator blocking.
  - Evaluated in `gateway/feature/crawlers/internal/called_from_hot_path.go`, which the hot path asks right after access lock and human-check endpoints, before the blocks for one website, behaviour and WAF, so blocked crawlers incur minimal CPU cost (`monitoring.BlockedCrawler`, Prometheus `schild_crawler_requests_total`).
  - Verified good bots (`search_engine`, `monitoring`, `preview_social`, `feed_reader`) bypass browser verification ([`FEAT-08`](browser-check.md)) unless explicitly blocked by the website's crawler policy.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { bots { … } }`):** `ranges_fetch` (default `true`), `verify.ranges` (default `true`), `verify.fcrdns` (default `false`), `robots_upstream` (where the `robots.txt` of the websites is read when it is not the backend Schild finds in the Caddyfile). A change needs a reload.
- **APIs:** Dashboard `GET/PUT /api/v0/websites/{website}/crawlers`, bot overview endpoints; Agent `GET/POST /agent/v0/crawlers` (`crawlers:write`), `GET /agent/v0/bots`.
- **Contracts:** [`contracts/bot-catalogue.schema.json`](../../contracts/bot-catalogue.schema.json), [`contracts/bot-match.schema.json`](../../contracts/bot-match.schema.json), [`contracts/crawler-policy.schema.json`](../../contracts/crawler-policy.schema.json).

## 4. Invariants & Acceptance Criteria

- **AC-1:** Go (`gateway/feature/bots/internal`) and contract reference (`contract/bots`) agree on every UA/range match across golden vectors and fuzzing (`FuzzMatchEqualsContract`).
- **AC-2:** Proven impersonators (`mismatch`) are blocked when impersonator blocking is enabled and also lose search-engine exemptions in `aggressive_crawl` and `humancheck`.
- **AC-3:** `bots.verify.fcrdns` defaults to `false`, ensuring zero outbound DNS queries carrying visitor IPs out of the box.

## 5. Known Gaps & Non-Goals

- **`robots.txt` compliance observation is disabled in standalone ingress mode** (`newRobotsObserverOf` in `gateway/feature/bots/internal/bots_service.go` returns `nil` when `cfg.CaddyIngress()` is true; in proxy mode it runs only with the monitoring on), leaving the dashboard's `robots.txt` status permanently `"unklar"` on default ingress deployments.
- Web Bot Auth (RFC 9421 cryptographic bot signatures) is not implemented yet.
- Integration API does not yet expose crawler policy endpoints.

## 6. Code & Verification Map

- **Implementation:** `gateway/feature/bots/` (the Caddy module `schild.bots`; `config/` holds its settings, `internal/bots_service.go` is the module in one config, `internal/bot_detector.go` the match and the verification, `internal/bots_state.go` what outlives a reload: fetched ranges, names of addresses, copies of `robots.txt`; a build without it names and verifies no bot, stored crawler rules block nothing, and a user agent that calls itself a bot still counts as no visitor), `gateway/feature/bots/bots.go` (what others ask it), `gateway/feature/crawlers/` (the Caddy module `schild.crawlers`; `internal/crawlers_service.go` is the module in one config, `internal/crawlers_state.go` the policies in force, `internal/compiled_policy.go` the policy made for the check of a request, `internal/called_from_hot_path.go` that check and the answer; a build without it blocks no crawler, and the agent API answers 404 `not_found`), `dashboard/apps/client-dashboard/src/views/WebsiteCrawlersView.vue`
- **Contracts:** `contract/bots/`, `contract/crawlers/`
- **Tests:** `gateway/feature/bots/{config,caddymodule}/*_test.go`, `gateway/feature/bots/internal/*_test.go` (`FuzzMatchEqualsContract`), `gateway/feature/crawlers/internal/*_test.go`, `gateway/feature/hot_path/internal/request_path/crawlers_test.go`, `gateway/feature/crawlers/test/crawlers_module_test.go` and `gateway/feature/bots/test/bots_module_test.go` (reload, a build without the module)
- **Related ADRs:** [`ADR-0001`](../adr/0001-contracts-first-dual-crosscheck.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md)

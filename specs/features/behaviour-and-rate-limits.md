---
id: FEAT-05
title: Behaviour Scenarios & Rate Limits
domain: protection
status: live
updated: 2026-12-30
summary: Detects multi-request abuse locally across five fixed scenarios and CMS preset/custom rate limits, with escalating blocks, hosting 7-day persistence, and strict CGNAT/mobile/Tor safeguards.
---

# FEAT-05: Behaviour Scenarios & Rate Limits

## 1. Purpose & Scope

Catches abuse patterns that look harmless in isolation (brute-force logins, credential stuffing, 404 path probing, aggressive crawling, repeated WAF violations) and bounds per-route request rates locally without external threat-intel feeds.

## 2. Behavior & Rules

- **Client key:** IPv4 `/32` (never coarser than `/24`), IPv6 `/64`.
- **Five fixed scenarios (sliding two-window counters, 5-min cooldown per hit):**
  - `login_bruteforce` (default `block` after the learning period): 5 failed logins / 1 min or 30 / 1 h.
  - `credential_stuffing` (default `block` after the learning period): 10 distinct usernames / 10 min per client (50 site-wide observed). Uses a keyed in-memory `userSketch` (16-bit hash digests for the first 32 names per window; plain usernames are never stored).
  - `path_probing` (default `block` after the learning period): 20 distinct 404/403 paths / 1 min (known scanner paths `.env`, `.git/`, `phpmyadmin`, etc. weigh 5, including when stopped by the WAF before reaching the app; static files excluded).
  - `aggressive_crawl` (default `detect`): 120 non-static GET/HEAD / 1 min and 10× the site's per-client baseline.
  - `waf_repeat` (default `block` after the learning period): 2 distinct blocking-intent WAF rules across ≥2 requests / 1 min.
- **Six CMS presets (`behaviour.presets`, default all):** WordPress, Joomla, Drupal, Nextcloud, TYPO3, Laravel (plus generic). Preset rate limits act **immediately** (no learning period): `login` (10/min), `password-reset` (3/10 min), and `xmlrpc` (10/min) default to **`block`**; `search` (30/min), `contact` (5/10 min), and `api-write` (60/min, burst 120) default to `detect`.
- **Custom rate limits:** Configured in the Caddy config (`rate_limit <id> { … }`) or dashboard; wildcard-only routes require `confirm_website_wide`. Dashboard offers 24 h dry-run replay (`POST /api/v0/behaviour/rate-limits/dry-run`).
- **Escalation ladder & persistence:** `15 min → 1 h → 4 h → 24 h` within 24 h repeat memory; cap `24 h` (`7 days` `hostingBlockCap` for `net_class: hosting`). Blocks ≤24 h live in memory; blocks >24 h (`persistOver`) persist in `schild.db` across restarts.
- **Shared-network & allowlist exemptions:** `net_class` `cgnat`, `mobile`, and `tor` are **never** blocked by behaviour or rate limits (reason `net_class`); allowlisted clients, trusted proxies, and released senders are exempted. Verified/unverified search-engine UAs are not blocked by `aggressive_crawl` unless proven impersonators (`bots.Mismatch`).
- **Bounded memory:** Sharded fixed-capacity tables (65,536 keys, 65,536 rate-limit buckets, 16,384 blocks, 256 sites) with random eviction and 1-min idle sweeps.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { behaviour { … } }`):** `scenario <id> { mode, count, window, … }`, `presets`, `preset_limits_mode`, `preset_limit <id> <mode>`, `rate_limit <id> { route, limit, window, … }`, `distributed { … }` (`learning` default `14d`). Lengths of time have a unit; the APIs, the events and `schild.db` count in whole seconds (`window_s`). A value in the Caddyfile is fixed: the dashboard shows it and answers a change with 409 `config_limit`. The settings with their defaults and checks are `BehaviourConfig` in `gateway/feature/behaviour/config`.
- **Changed at run time:** the dashboard changes scenarios, thresholds, preset limits, detectors and its own rate limits (`BehaviourRuntimeConfig`). A mode or threshold set in the Caddyfile is fixed: the API names it in `fixed` and answers 409 `config_limit` to a change. `preset_limits_mode` is no such value, it is the mode of every preset limit nobody chose one for. Rate limits come after those of the config. The module keeps them in `schild.db` (`behaviour_runtime_config_v1`, `behaviour_rate_limits_v1`) and shares them with the group itself. What an older version kept in `settings_overlay_v1` it takes over once, at its first start.
- **Without the module:** the module runs in every build that has it, also when the config does not name it. A build without `schild.behaviour` applies no rule, no rate limit and no block of a client, whatever is stored.
- **APIs:** Dashboard `/api/v0/behaviour/*`, `/api/v0/settings`; events `schild.behaviour.triggered.v1`, `schild.ratelimit.exceeded.v1`.
- **Contracts:** [`contracts/events.schema.json`](../../contracts/events.schema.json).

## 4. Invariants & Acceptance Criteria

- **AC-1:** `cgnat`, `mobile`, and `tor` addresses are never hard-blocked by scenarios or rate limits (`TestSharedAddressesNeverBlocked`, `TestTorNeverBlockedOrLimited`).
- **AC-2:** A flood of 1,000,000 distinct client IPs stays within bounded memory tables (~30 MiB heap growth, `TestFloodBoundedMemory`).
- **AC-3:** Blocks exceeding 24 h (`hostingBlockCap`, 7 d) survive a gateway restart via `schild.db` persistence.
- **AC-4:** Preset limits `login`, `password-reset`, and `xmlrpc` enforce `block` from day one; scenarios wait for the learning period.

## 5. Known Gaps & Non-Goals

- Custom rate-limit `website` currently matches a single `Host` string rather than a derived website ID (`Limit.matches` in `gateway/feature/behaviour/internal/behaviour_engine/rate.go`), requiring duplicate rules for multi-host websites.
- The counts of a rate limit lie under its position in the list. When limits are added or removed, a client's count can go on under another limit (RFC-0153, "Older bugs").

## 6. Code & Verification Map

- **Implementation:** the module `schild.behaviour` in `gateway/feature/behaviour/` (`internal/` for what is stored and shared, and for the answers to a request, `internal/behaviour_engine/` for the engine, `caddymodule/`; the root folder is the contract for other features).
- **Contracts:** `contract/config/`, `contract/events/`
- **Tests:** `gateway/feature/behaviour/**/*_test.go`, `gateway/feature/behaviour/test/behaviour_module_test.go`, `gateway/caddyplugin/behaviour_reload_test.go`, `gateway/feature/hot_path/internal/request_path/monitor_test.go`
- **Related ADRs:** [`ADR-0002`](../adr/0002-no-sync-storage-in-hot-path.md), [`ADR-0004`](../adr/0004-unified-rule-repositories.md)

---
id: FEAT-05
title: Behaviour Scenarios & Rate Limits
domain: protection
status: live
updated: 2026-12-19
summary: Detects multi-request abuse locally across five fixed scenarios and CMS preset/custom rate limits, with escalating blocks, hosting 7-day persistence, and strict CGNAT/mobile/Tor safeguards.
---

# FEAT-05: Behaviour Scenarios & Rate Limits

## 1. Purpose & Scope

Catches abuse patterns that look harmless in isolation (brute-force logins, credential stuffing, 404 path probing, aggressive crawling, repeated WAF violations) and bounds per-route request rates locally without external threat-intel feeds.

## 2. Behavior & Rules

- **Client key:** IPv4 `/32` (never coarser than `/24`), IPv6 `/64`.
- **Five fixed scenarios (sliding two-window counters, 5-min cooldown per hit):**
  - `login_bruteforce` (default `block` after `learning_days`): 5 failed logins / 1 min or 30 / 1 h.
  - `credential_stuffing` (default `block` after `learning_days`): 10 distinct usernames / 10 min per client (50 site-wide observed). Uses a keyed in-memory `userSketch` (16-bit hash digests for the first 32 names per window; plain usernames are never stored).
  - `path_probing` (default `block` after `learning_days`): 20 distinct 404/403 paths / 1 min (known scanner paths `.env`, `.git/`, `phpmyadmin`, etc. weigh 5; static files excluded).
  - `aggressive_crawl` (default `observe`): 120 non-static GET/HEAD / 1 min and 10× the site's per-client baseline.
  - `waf_repeat` (default `block` after `learning_days`): 2 distinct blocking-intent WAF rules across ≥2 requests / 1 min.
- **Six CMS presets (`behaviour.presets`, default all):** WordPress, Joomla, Drupal, Nextcloud, TYPO3, Laravel (plus generic). Preset rate limits act **immediately** (no learning period): `login` (10/min), `password-reset` (3/10 min), and `xmlrpc` (10/min) default to **`block`**; `search` (30/min), `contact` (5/10 min), and `api-write` (60/min, burst 120) default to `observe`.
- **Custom rate limits:** Configured in the Caddy config (`behaviour.rate_limits`) or dashboard; wildcard-only routes require `confirm_site_wide: true`. Dashboard offers 24 h dry-run replay (`POST /api/v0/behaviour/rate-limits/dry-run`).
- **Escalation ladder & persistence:** `15 min → 1 h → 4 h → 24 h` within 24 h repeat memory; cap `24 h` (`7 days` `hostingBlockCap` for `net_class: hosting`). Blocks ≤24 h live in memory; blocks >24 h (`persistOver`) persist in `schild.db` across restarts.
- **Shared-network & allowlist exemptions:** `net_class` `cgnat`, `mobile`, and `tor` are **never** blocked by behaviour or rate limits (reason `net_class`); allowlisted clients, trusted proxies, and released senders are exempted. Verified/unverified search-engine UAs are not blocked by `aggressive_crawl` unless proven impersonators (`bots.VerMismatch`).
- **Bounded memory:** Sharded fixed-capacity tables (65,536 keys, 65,536 rate-limit buckets, 16,384 blocks, 256 sites) with random eviction and 1-min idle sweeps.

## 3. Interfaces & Configuration

- **Config (Caddy JSON, `apps.schild.modules.behaviour`):** `scenarios.*`, `presets`, `preset_limits`, `preset_limit_modes`, `rate_limits`, `distributed.*` (`distributed.learning_days` default `14`). `schild.yaml` has no section `behaviour`. The settings with their defaults and checks are `BehaviourConfig` in `gateway/internal/feature/behaviour/config`.
- **Changed at run time:** the dashboard changes scenarios, thresholds, preset limits, detectors and its own rate limits (`BehaviourRuntimeConfig`). They win over the config, field by field; rate limits come after those of the config. The module keeps them in `schild.db` (`behaviour_runtime_config_v1`, `behaviour_rate_limits_v1`) and shares them with the group itself. What an older version kept in `settings_overlay_v1` it takes over once, at its first start.
- **Without the module:** a build without `schild.behaviour` does not start, unless its Caddy config lists the modules to run and leaves it out. Such a gateway warns at every start and reload, and it does not start while a rule or limit that was switched on in the dashboard, or a block for a website, is stored.
- **APIs:** Dashboard `/api/v0/behaviour/*`, `/api/v0/settings`; events `schild.behaviour.triggered.v1`, `schild.ratelimit.exceeded.v1`.
- **Contracts:** [`contracts/events.schema.json`](../../contracts/events.schema.json).

## 4. Invariants & Acceptance Criteria

- **AC-1:** `cgnat`, `mobile`, and `tor` addresses are never hard-blocked by scenarios or rate limits (`TestSharedNetClassNeverBlocked`).
- **AC-2:** A flood of 1,000,000 distinct client IPs stays within bounded memory tables (~30 MiB heap growth, `TestFloodBoundedMemory`).
- **AC-3:** Blocks exceeding 24 h (`hostingBlockCap`, 7 d) survive a gateway restart via `schild.db` persistence.
- **AC-4:** Preset limits `login`, `password-reset`, and `xmlrpc` enforce `block` from day one; scenarios wait for `learning_days`.

## 5. Known Gaps & Non-Goals

- Custom rate-limit `site` currently matches a single `Host` string rather than a derived website ID (`Limit.matches` in `gateway/internal/feature/behaviour/impl/behaviour_engine/rate.go`), requiring duplicate rules for multi-host websites.
- The counts of a rate limit lie under its position in the list. When limits are added or removed, a client's count can go on under another limit (RFC-0153, "Older bugs").
- Legacy `challenge` mode on behaviour scenarios is deprecated and mapped to `observe` (browser verification is configured per website via [`FEAT-08`](browser-check.md)).

## 6. Code & Verification Map

- **Implementation:** the module `schild.behaviour` in `gateway/internal/feature/behaviour/` (`impl/` for what is stored and shared, `impl/behaviour_engine/` for the engine, `impl/requests/` between the gate and the engine, `caddymodule/`; the root folder is the contract for the gate and other features), `gateway/internal/core/gate/behaviour.go`. A build without the module starts only with every scenario, detector and rate limit off
- **Contracts:** `contract/config/`, `contract/events/`
- **Tests:** `gateway/internal/feature/behaviour/**/*_test.go`, `gateway/internal/core/behaviour_module_test.go`, `gateway/caddyplugin/behaviour_reload_test.go`, `gateway/internal/core/gate/monitor_test.go`
- **Related ADRs:** [`ADR-0002`](../adr/0002-no-sync-storage-in-hot-path.md), [`ADR-0004`](../adr/0004-unified-rule-repositories.md)

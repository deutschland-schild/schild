---
id: ADR-0004
title: Unified rule repositories without global protection mode or approvals
scope: gateway
status: accepted
date: 2026-11-18
supersedes: ""
summary: OWASP CRS, CrowdSec Hub, and operator rules share one repository abstraction with per-repository off/detect/block states, replacing global protection modes and manual rule approval queues.
---

# ADR-0004: Unified rule repositories without global protection mode or approvals

## Context

Early prototypes had a global gateway `mode` (`observe` | `review` | `autoblock`) plus manual per-rule approval queues for CrowdSec Hub updates. In practice, operators found two overlapping layers of switches confusing ("is CRS blocking because the repo is on, or observing because the gateway mode is observe?") and rarely reviewed individual CVE virtual patches by hand.

## Decision

1. **Three uniform repositories (`contract/rules`, `gateway/internal/ruleset`):** Every WAF rule belongs to `crs` (embedded OWASP CRS 4.31), `crowdsec` (public CrowdSec Hub virtual patches: image snapshot + background updates), or `local` (`rules.local.dir` operator `*.conf` files).
2. **One three-state switch per repository:** `off` (unloaded, no fetch), `detect` (matches recorded as `would_block` with reason `source_detect`, never blocks), or `block` (enforces). Defaults: `crs: block`, `local: block`, `crowdsec: detect`.
3. **No global protection mode and no approval queue:** `schild.yaml` has no key `mode`, and an old line is refused; only `profile: test` dry-runs everything. Newly downloaded CrowdSec Hub updates automatically run in `settling` (detect-only) for `settling_s` (default 24 h) before enforcing when the repository is on `block`.
4. **Atomic zero-downtime swaps:** Switching `off` ↔ `detect`/`block` or reloading rules compiles a new Coraza instance in the background (~60 ms) and swaps an `atomic.Pointer` (`Engine.Swap`), leaving in-flight requests undisturbed. Switching `detect` ↔ `block` requires no rebuild.
5. **Per-website state overrides:** `websites.<id>.rules.<repo>.state` in `schild.yaml` overrides the gateway state per website (cannot enable a repository that is globally `off`).
6. **Operator rule safety floor:** Local rules cannot disable the WAF engine or body inspection (`SecRuleEngine`, `SecRequestBodyAccess`, `SecRequestBodyLimit*`, `ctl:ruleEngine`, `ctl:requestBodyAccess`, `ctl:requestBodyLimit`, `Include` are refused).

## Consequences

- **Positive:** One mental model across config, dashboard, and Agent API; predictable out-of-the-box protection without manual approval bottlenecks.
- **Trade-offs:** Operators wanting a full dry-run across every source must either set each source to `detect`/`observe` or run `profile: test` (dev builds only).
- **Enforcement:** `contract/rules` golden vectors (`rule-effect`), `gateway/internal/hotpath/waf` (`TestAtomicSwapUnderLoad`, `TestStartRefusesRulesThatTakeTheBodyAway`), `gateway/internal/ruleset`.

## Alternatives Considered

- **Global `observe`/`review`/`autoblock` mode plus per-source overrides:** Rejected due to combinatorial confusion in the UI and config.
- **Manual approval queue for CrowdSec virtual patches:** Rejected because time-sensitive CVE patches lost value waiting for manual review; settling time (`settling_s`) provides safer automatic rollout.

## Notes

- **2026-12-24:** The code moved with [RFC-0153](../rfcs/0153-schild-core-caddy-module.md) and [RFC-0174](../rfcs/0174-minimal-core-hot-path-module.md); the decision stands. The rules are the module `schild.waf` (`gateway/internal/feature/waf`), with `gateway/internal/ruleset` in its `ruleset/` and `impl/registry/`. Its settings lie in Caddy's JSON (`apps.schild.modules.waf`), so `rules.local.dir` is `local.dir` there. `TestAtomicSwapUnderLoad` is in `gateway/internal/feature/hot_path/impl/request_path`, `TestStartRefusesRulesThatTakeTheBodyAway` in `gateway/internal/core`.

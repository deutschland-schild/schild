---
id: ADR-0017
title: Self-Hosted Stateless Browser Check (PoW + HMAC Cookie, Zero Third-Party CAPTCHA)
scope: gateway
status: accepted
date: 2026-11-12
supersedes: ""
summary: Implements browser challenges locally via bounded SHA-256 Proof-of-Work and a tracking-free HMAC clearance cookie (__Host-schild_clr) with a No-JS fallback, avoiding third-party CAPTCHA trackers.
---

# ADR-0017: Self-Hosted Stateless Browser Check (PoW + HMAC Cookie, Zero Third-Party CAPTCHA)

## Context

When a website faces automated scraping or HTTP floods, operators need a lightweight friction step ("Kurze Prüfung" / Under Attack mode) without sending visitor IPs, browser fingerprints, or behavioral telemetry to US/third-party CAPTCHA providers (Cloudflare Turnstile, Google reCAPTCHA, hCaptcha) and without locking out accessibility users or non-JS clients under normal operation.

## Decision

1. **100 % self-hosted, zero third-party requests:** The browser check interstitial is served directly from `schild` under a randomized per-installation path prefix (`/_s-<random>/`) so ad-block/filter lists cannot break every Schild site with one global rule. No external scripts, fonts, or APIs are contacted.
2. **Stateless HMAC clearance cookie (`__Host-schild_clr`):** After solving a bounded SHA-256 Proof-of-Work challenge (search bound `difficulty` `1000..250000`, default `50000`, ~0.3–1 s in JS), `schild` issues a short-lived (`<= 60 min`, default 30 min) `HttpOnly; SameSite=Lax; Secure` cookie carrying **no user identifier** — only version, kind, expiry, and an HMAC bound to Host, truncated IP prefix (IPv4 `/24` or IPv6 `/56`), and User-Agent.
3. **No-JS fallback (except Under Attack):** Outside active `under_attack` mode, visitors without JavaScript can pass via a plain HTML form button (`POST {prefix}continue`) with an HMAC-signed token; during `under_attack`, No-JS submissions are rejected (`403`) per [`contracts/human-check.md`](../../contracts/human-check.md).
4. **Opt-in by default (`mode: off`) & good-bot bypass:** Disabled out of the box so sites never show unexpected interstitials or § 25 TDDDG surprises until enabled by the operator; verified good bots (`FEAT-07`) bypass challenges automatically.
5. **Cluster-synchronized keys:** Challenge and clearance HMAC keys are generated once and replicated across cluster nodes (`ADR-0010`) so a visitor cleared on node A stays cleared on node B.

## Consequences

- **Positive:** Zero third-party data transfer, zero per-visitor server state, zero tracking identifier in the cookie, seamless cluster failover, and verified good-bot preservation.
- **Trade-offs:** Proof-of-Work raises attacker CPU cost rather than proving human identity against sophisticated headless browser farms; operators rely on layered behaviour/wave detection (`FEAT-05`, `FEAT-06`) alongside it.
- **Enforcement:** Verified by `contract/humancheck` + `contracts/vectors/human-check/` (`mise run //contract:test:vectors`) and `gateway/internal/gate/humancheck_test.go`.

## Alternatives Considered

- **Cloudflare Turnstile / hCaptcha / reCAPTCHA:** Violates Schild's operator privacy boundary ([ADR-0008](0008-operator-boundary-data-minimization.md)) and introduces external availability dependencies.
- **Server-side session table per cleared visitor:** Adds mutable storage writes on the hot path ([ADR-0002](0002-no-sync-storage-in-hot-path.md)) and creates a memory-exhaustion target during floods.

## Related

- Feature Specs: [`FEAT-08`](../features/browser-check.md), [`FEAT-07`](../features/bots-and-crawlers.md)
- Contract: [`contracts/human-check.md`](../../contracts/human-check.md)
- Related ADRs: [`ADR-0002`](0002-no-sync-storage-in-hot-path.md), [`ADR-0008`](0008-operator-boundary-data-minimization.md), [`ADR-0010`](0010-storeless-p2p-cluster.md)

## Notes

- **2026-12-24:** The code moved with [RFC-0174](../rfcs/0174-minimal-core-hot-path-module.md); the decision stands. The test is `gateway/internal/feature/hot_path/impl/request_path/humancheck_test.go`, the page is in `gateway/internal/feature/humancheck/impl/interstitial_page`.

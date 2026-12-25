---
id: ADR-0014
title: Embedded Caddy v2 Ingress Runtime and Pre-Rewrite Directive Ordering
scope: gateway
status: accepted
date: 2026-10-28
supersedes: ""
summary: Embeds Caddy v2 inside schild as the default TLS/ACME ingress and enforces ordering the schild handler before redir so every backend route is inspected before rewrites.
---

# ADR-0014: Embedded Caddy v2 Ingress Runtime and Pre-Rewrite Directive Ordering

## Context

Small and medium German operators need a single-command web firewall that terminates TLS (Let's Encrypt / ACME, including DNS-01 for wildcards) without configuring a second reverse proxy in front of Schild. At the same time, operators who already run nginx, Apache, or a cloud load balancer must still be able to place Schild in front as a plain HTTP reverse proxy. If a web server rewrites or redirects paths before Schild sees them, WAF rules, path exceptions, and access locks can be bypassed or misattributed.

## Decision

1. **Embedded Caddy v2 as default ingress (`gateway/internal/hotpath/caddymod`):** `schild` compiles Caddy v2 (`v2.11.9`) plus `caddy-dns/hetzner/v2` directly into the gateway binary for ports `80`/`443` with automatic TLS/ACME and zero-downtime live reloads (`SO_REUSEPORT` BPF socket preservation on Linux).
2. **Same pipeline behind a web server:** Plain HTTP behind another web server is a site on `http://:8080` in the same Caddyfile, so both setups feed the exact same HTTP handler — zero duplicate protection logic.
3. **Mandatory pre-`redir` ordering (`contracts/ingress-order.md`):** `http.handlers.schild` is registered strictly **before `redir`**, so Schild inspects the original client request before `rewrite`, `try_files`, `basic_auth`, `reverse_proxy`, or `php_fastcgi`.
4. **Fail-closed Caddyfile validation (`contract/ingress`):** `schild run`, `schild preflight`, and `schild ingress validate` refuse any site block reaching a backend (`reverse_proxy`, `php_fastcgi`, `handle_errors`, named routes) without an unconditional `schild` directive unless explicitly listed in `ingress.unprotected_sites`.

## Consequences

- **Positive:** One-command TLS + firewall deployment, zero-downtime config reloads (`schild ingress reload` / `load`), identical protection in ingress and proxy modes, and guaranteed inspection before any URL rewrite.
- **Trade-offs:** Larger gateway binary size due to embedded Caddy modules, and Caddyfile validation must reject pre-`schild` rewrites explicitly.
- **Enforcement:** Verified by `contract/ingress` + `contracts/vectors/ingress-order/` (`mise run //contract:test:vectors`) and `gateway/internal/hotpath/caddymod/*_test.go`.

## Alternatives Considered

- **Custom Go `net/http` TLS/ACME server:** Reimplements battle-tested HTTP/2, HTTP/3, OCSP stapling, ACME storage locking, and Caddyfile ergonomics from scratch.
- **Sidecar nginx/Envoy container:** Forces multi-container orchestration and breaks the single-binary Debian/systemd installation experience for small operators.

## Related

- Feature Spec: [`FEAT-01`](../features/ingress-and-proxy.md)
- Contract: [`contracts/ingress-order.md`](../../contracts/ingress-order.md)
- Related ADRs: [`ADR-0002`](0002-no-sync-storage-in-hot-path.md), [`ADR-0003`](0003-bounded-waf-and-fail-closed.md), [`ADR-0015`](0015-static-single-binary-and-embedded-ui.md)

## Notes

- **2026-12-24:** `ingress.unprotected_sites` is gone with [RFC-0174](../rfcs/0174-minimal-core-hot-path-module.md): a site block without Schild on purpose says `schild off` in the Caddyfile. A site block that reaches a backend with neither `schild` nor `schild off` is refused as before. `schild ingress reload` and `schild ingress load` are `schild reload`. `gateway/internal/hotpath/caddymod` is `gateway/internal/core/caddymodule` and `gateway/internal/feature/hot_path/caddymodule`, the validation is in `gateway/internal/feature/hot_path/impl/no_backend_without_schild`, and `internal/gate` is `gateway/internal/feature/hot_path/impl/request_path`.

---
id: ADR-0007
title: Separate listeners and auth models per API purpose
scope: gateway
status: accepted
date: 2026-12-09
supersedes: ""
summary: Public traffic, Dashboard, Agent API, Integration API, metrics, health, and cluster mesh run on separate listeners with purpose-built authentication and bind policies.
---

# ADR-0007: Separate listeners and auth models per API purpose

## Context

Multiplexing administrative APIs onto public website ports (80/443) or sharing one auth mechanism across browser sessions, CLI automation, and hoster portals expands the blast radius of misconfigurations, CSRF bugs, and leaked credentials.

## Decision

Every operational surface uses its own listener, URL prefix, bind policy, and authentication model:

| Surface | Default / Config | Auth model | Bind policy |
| --- | --- | --- | --- |
| Public traffic | `:80`/`:443` (ingress) or a site on `:8080` behind a web server | Public visitor traffic | Public |
| Dashboard API | `dashboard.listen` (`127.0.0.1:8788`, `/api/v0`) | Argon2id password, `schild_session` cookie + `X-CSRF-Token` + Origin/Host check | Loopback by default; non-loopback requires TLS 1.3 (`dashboard.tls`); wildcard plain HTTP refused without `SCHILD_DASHBOARD_ANY_INTERFACE=1` |
| Agent API | `listen` of the module `agentapi` (`127.0.0.1:8789`, `/agent/v0`) | Host-created bearer tokens (`sat1_`, SHA-256 stored, single scope) | Loopback by default (`0.0.0.0` in container or with `SCHILD_AGENT_API_ANY_INTERFACE=1`) |
| Integration API | `listen` of the module `integrationapi` (`127.0.0.1:8790`, `/integration/v0`, off by default) | Portal key (`spk1_`) → short website-scoped session (`sst1_`) | Loopback or private IP with mandatory TLS; refuses browser `Origin` |
| Metrics | `metrics.listen` (`127.0.0.1:9101`) | Read-only `/metrics`, `/healthz`, `/readyz` | Loopback / internal |
| Readiness | `health_listen` (optional, e.g. `:8081`) | Unauthenticated `/readyz`, `/health`, `/healthz` + PROXY protocol v1/v2 | Private network (load balancers) |
| Cluster mesh | `cluster.listen` (private IP) | Mutual TLS 1.3 with Ed25519 node keys + group secret admission | Private network only |

## Consequences

- **Positive:** Administrative endpoints are physically unreachable over public website ports; token leaks stay confined to one scope and one surface; dashboard plain-HTTP exposure off loopback is prevented by default.
- **Trade-offs:** Operators configuring multiple listeners must ensure no two active listeners share a port (`contract/config` rejects collisions at startup).
- **Enforcement:** `contract/config` validation tests, `gateway/internal/core/gateway.go` bind checks, and per-listener HTTP handler tests.

## Alternatives Considered

- **Single HTTP server with path-based routing for `/api/v0` and `/agent/v0`:** Rejected because a single reverse-proxy misconfiguration could expose admin APIs to the public internet.
- **Allowing plain-HTTP dashboard on VPN interfaces:** Rejected because VPN interfaces can span shared networks and session cookies require TLS transport confidentiality.

## Notes

- **2026-12-24:** The bind checks are no longer in `gateway/internal/core/gateway.go`. They are in `gateway/internal/core/caddy_config/listen.go` and `own_listeners.go`, and for the dashboard in `gateway/internal/feature/dashboard/listen.go`. The decision stands.

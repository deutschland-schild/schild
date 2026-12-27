---
id: FEAT-14
title: Portal Integration API
domain: platform
status: partial
updated: 2026-12-24
summary: Provides a dedicated backend-to-backend API (/integration/v0) for hoster and agency portals with portal keys, short single-website sessions, strict isolation, and 8 granular capabilities.
---

# FEAT-14: Portal Integration API

## 1. Purpose & Scope

Enables hosters and agencies to embed per-website traffic reports, blocked events, narrow rule exceptions, own IPs, website blocks, and access/maintenance toggles inside their own customer portals without introducing customer logins into `schild`.

## 2. Behavior & Rules

- **Listener & transport:** Disabled by default (`enabled: false`). Default bind `127.0.0.1:8790`; private IP binds require TLS and `allowed_hosts`. Refuses any request carrying a browser `Origin` header or unmatched `Host` (`403 forbidden`).
- **Two-tier auth (`spk1_` → `sst1_`):**
  - **Portal keys (`spk1_`):** Created on the host (`schild portal add`, max 64 keys/gateway, SHA-256 stored, cluster-replicated) naming allowed websites (or `--all-websites`) and capabilities.
  - **Short sessions (`sst1_`):** Minted by the portal backend (`POST /integration/v0/sessions`) for **exactly one website**, carrying an opaque portal `actor` ID, explicit capability subset, and TTL (`60..3600 s`, default `900 s`). Valid across every node of a cluster; immediately invalidated on `DELETE /session`, key revocation, or capability removal.
- **All 8 implemented capabilities (`contract/integration`):**
  `traffic:read`, `events:read`, `exceptions:write`, `allowlist:write` (max 50/site, `no_block`), `blocks:write` (max 50/site, website-only), `blocks:release`, `access:write` (access lock + maintenance), `addresses:full` (opt-in full visitor IPs; default is `/24`/`/48` + per-website keyed pseudonym).
- **Strict isolation & budgets:**
  - Website ID is always derived from the session token, never from URL parameters; foreign event/exception IDs answer `404 not_found` identically to unknown IDs.
  - Limits: 600 req/min & 8 concurrent per key/session, 32 concurrent total, 60 writes/h per website, 600 writes/h per gateway, 4 KiB request body, 1 MiB response, 30 s in-memory report cache.
  - `schild portal data-from WEBSITE TIME|now|none` (and Agent API `portal:write`) cuts off historical data when a domain changes owner.
  - Every mutation and refused call writes an entry to `audit.db` (`actor: integration`).

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { integration_api [<listen>|off] { … } }`; without the block it is off):** `allowed_hosts`, `tls <cert_file> <key_file>`, `requests_per_minute_per_key`, `max_concurrent_per_key`, `max_concurrent`, `sessions_per_minute_per_key`, `writes_per_hour_per_website`, `writes_per_hour`. A name without a suffix is for the whole gateway. A config whose listen address is the address of a website or of another listener of schild is refused, at a start and at a reload (`ADR-0007`).
- **CLI:** `schild portal add|list|revoke|website|prune|data-from`.
- **API & Contract:** [`contracts/api/integration.openapi.yaml`](../../contracts/api/integration.openapi.yaml) (`GET /integration/v0/openapi.json`, `contract/integration/`).

## 4. Invariants & Acceptance Criteria

- **AC-1:** A session for website A cannot read, probe existence of, or mutate any resource belonging to website B (`404 not_found`).
- **AC-2:** Portal sessions can remove only rule exceptions created via the Integration API (`409 not_own` for operator-created rules on the same exception).
- **AC-3:** Session requests asking for capabilities not granted to the portal key for that website are refused with `403 capability_required` (never silently narrowed).

## 5. Known Gaps & Non-Goals

- `GET /blocks` lists only the addresses blocked for the website, although the API document promises the automatic blocks too.
- Unbuilt endpoints from the wider portal roadmap: `GET /history` (25-month daily rollups), `GET/PUT/DELETE /settings/{path}`, `/crawlers`, `/human-check`, standalone `website:read` tokens, and pathless/expiring exceptions.
- `GET /events/{event}/exception` currently returns `reason: "no_named_field"` even when `eligible: true` because stored events do not retain parameter names.

## 6. Code & Verification Map

- **Implementation:** `gateway/feature/integration_api/`, `gateway/feature/integration_api/internal/portal_api_keys/`, `gateway/feature/integration_api/internal/command_portal.go`, `gateway/feature/integration_api/caddymodule/` (Caddy module `schild.integration_api`), `gateway/feature/integration_api/internal/for_agent_api.go`, `gateway/feature/{accesslock,allowlist,blocked_addresses}/internal/for_integration_api.go` and `gateway/feature/behaviour/internal/for_integration_api.go` (the endpoints other modules bring; without the module an operation answers `404`)
- **Contracts:** `contract/integration/`, `contracts/api/integration.openapi.yaml`
- **Tests:** `contract/integration/*_test.go`, `gateway/internal/core/` integration API isolation tests
- **Related ADRs:** [`ADR-0006`](../adr/0006-content-addressed-rule-exceptions.md), [`ADR-0007`](../adr/0007-separate-listeners-and-auth-models.md), [`ADR-0009`](../adr/0009-single-tenant-gateway-portal-api.md)

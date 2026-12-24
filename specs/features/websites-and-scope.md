---
id: FEAT-04
title: Websites, Host Resolution, Scope Precedence & Cluster Routes
domain: core
status: partial
updated: 2026-12-19
summary: Derives websites from Caddyfile site blocks, resolves incoming requests to a website ID, enforces gateway-vs-website precedence, and supports declarative cluster-replicated routes.
---

# FEAT-04: Websites, Host Resolution, Scope Precedence & Cluster Routes

## 1. Purpose & Scope

Organizes observability, access protection, crawler policies, browser verification, rule exceptions, and portal isolation around **websites** rather than raw hostnames. Also enables declarative website routing (`/api/v0/routes`) synchronized across cluster nodes.

## 2. Behavior & Rules

- **Website derivation (`contract/websites`):**
  - In ingress mode, each Caddyfile site block becomes one website whose canonical ID is its first host (lowercased, Punycode, no port or trailing dot); all remaining hosts in the block are aliases.
  - In proxy mode, all requests map to a single implicit website (`default`, or configured `upstream.site_hosts`).
  - Exact host matches beat wildcards; requests whose `Host` matches no website fall back to gateway-only scope.
- **Decision precedence per request (`contracts/website-scope.md`):**
  1. **Operator own IPs** (gateway-scoped allowlist, `bypass_waf` or `no_block`)
  2. **Gateway manual blocks** (operator dashboard or agent blocks)
  3. **Website own IPs** (website-scoped allowlist, capped at `no_block`, max 50 via Integration API)
  4. **Website manual blocks** (`website_blocks_v1`, scoped to this website only, never reaches host nftables)
  5. **Automatic blocks, scenarios, and rate limits** (`internal/feature/behaviour`)
- **Currently supported per-website settings:**
  - `schild.yaml`: `websites.<id>.rules.{crs,crowdsec,local}.state` (overrides gateway state; cannot turn on a globally `off` repository).
  - Runtime / APIs: access lock & maintenance, crawler policy, browser verification (`human-check`), rule exceptions, website own IPs, website manual blocks (the last two via Integration API).
- **Declarative cluster routes (`ClassRoutes`, `/api/v0/routes`):**
  - Dashboard API creates/updates/deletes routes (`upstream` ≤256 B, encoded route ≤32 KiB) replicated as signed `routes` cluster records and dynamically appended to the running Caddy configuration without restart. On host collision between two nodes, the earlier HLC record wins deterministically.

## 3. Interfaces & Configuration

- **Config (`schild.yaml`):** `websites.<id>.rules.<repo>.state`, `upstream.site_hosts`. In Caddy's JSON: `apps.schild.modules.monitoring`, key `websites.max_tracked` (default `32`, max `4096`).
- **APIs:** Dashboard `GET /api/v0/websites`, `GET/PUT/DELETE /api/v0/routes`; Agent `GET /agent/v0/websites`; Integration `GET /integration/v0/website`.
- **Contracts:** [`contracts/website-scope.md`](../../contracts/website-scope.md), [`contracts/cluster.md`](../../contracts/cluster.md) (§4a, §5 `routes`), `contract/websites/`, `contract/routes/`.

## 4. Invariants & Acceptance Criteria

- **AC-1:** A setting, allowlist entry, block, or exception scoped to website A never alters request handling on website B.
- **AC-2:** Operator/agent manual blocks take precedence over website-scoped own IPs, while operator own IPs beat manual blocks and website own IPs beat website manual blocks and rate limits (`TestWebsiteScopeAllowlistPrecedenceAgainstManualBlocks`).
- **AC-3:** Route host resolution in `gateway/internal/core/caddy_config` matches Caddy's own matcher across fuzzed inputs (`FuzzResolveFollowsCaddy`).

## 5. Known Gaps & Non-Goals

- Declarative `sites[]` list in `schild.yaml` (`unknown_host: reject`, `redirect_aliases: 308`) is not built; websites come from the Caddyfile.
- General per-website settings (`behaviour.block_scope`, per-website scenario thresholds, per-website `rate_limits` by website ID instead of single `Host`, per-website `privacy` erasure) and v2 cluster records are not built yet.
- Dashboard UI does not yet expose CRUD for website-scoped own IPs or website-scoped manual blocks (Integration API only).

## 6. Code & Verification Map

- **Implementation:** `gateway/internal/core/modules/` (`WebsitesOfConfig`), `gateway/internal/feature/monitoring/impl/website_slots.go` (the counters per website), `gateway/internal/feature/allowlist/impl/`, `gateway/internal/feature/blocked_addresses/` (module `schild.blocked_addresses`), `gateway/internal/feature/hot_path/impl/request_path/gate.go`, `gateway/internal/feature/dynamic_routes/` (module `schild.dynamic_routes`), `gateway/internal/feature/cluster/impl/routes.go`
- **Contracts:** `contract/websites/`, `contract/routes/`, `contracts/vectors/website-*`
- **Tests:** `gateway/internal/feature/hot_path/impl/request_path/humancheck_test.go`, `gateway/internal/core/caddy_config` (`FuzzResolveFollowsCaddy`), `gateway/internal/feature/dynamic_routes/impl/*_test.go`, `gateway/internal/core/routes*_test.go`, `gateway/internal/core/cluster_*routes*_test.go`
- **Related ADRs:** [`ADR-0006`](../adr/0006-content-addressed-rule-exceptions.md), [`ADR-0009`](../adr/0009-single-tenant-gateway-portal-api.md), [`ADR-0010`](../adr/0010-storeless-p2p-cluster.md)

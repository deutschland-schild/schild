---
id: FEAT-04
title: Websites, Host Resolution, Scope Precedence & Cluster Routes
domain: core
status: partial
updated: 2026-12-24
summary: Takes the websites from the site blocks of the Caddyfile, gives each request the website of its site block, enforces gateway-vs-website precedence, and supports declarative cluster-replicated routes.
---

# FEAT-04: Websites, Host Resolution, Scope Precedence & Cluster Routes

## 1. Purpose & Scope

Organizes observability, access protection, crawler policies, browser verification, rule exceptions, and portal isolation around **websites** rather than raw hostnames. Also enables declarative website routing (`/api/v0/routes`) synchronized across cluster nodes.

## 2. Behavior & Rules

- **Website derivation (`contract/websites`):**
  - In ingress mode, each Caddyfile site block becomes one website. Its ID is the `name` in `schild { name intranet }`, or without one the first host of the block (lowercased, Punycode, no port or trailing dot); all remaining hosts in the block are aliases. Blocks with the same name are one website, and so are blocks without a name that share a host. A block without a name that gets another first host is a new website: settings, locks and numbers stay with the old ID. [`FEAT-01`](ingress-and-proxy.md) has the rules for the Caddyfile.
  - A site block that says `schild off` is listed as an unprotected website without numbers: Schild sees none of its requests.
  - In proxy mode, all requests map to a single implicit website (`default`, or configured `upstream.site_hosts`).
  - The website of a request is that of the site block Caddy chose. Schild goes by the `Host` only in proxy mode, for a site block with neither a host nor a name, and for `schild` in a named route while no website of the Caddyfile has a `name`. While two websites have the same host, a config with a site block that goes by the `Host` is refused, and the error asks for a `name` in that block. There an exact host beats a wildcard, and a request whose `Host` matches no website has gateway-only scope.
  - The websites of a config never change. A reload brings others, and a request that began before it stays with the website it began with.
- **Decision precedence per request (`contracts/website-scope.md`):**
  1. **Operator own IPs** (gateway-scoped allowlist, `bypass_waf` or `no_block`)
  2. **Gateway manual blocks** (operator dashboard or agent blocks)
  3. **Website own IPs** (website-scoped allowlist, capped at `no_block`, max 50 via Integration API)
  4. **Website manual blocks** (`website_blocks_v1`, scoped to this website only, never reaches host nftables)
  5. **Automatic blocks, scenarios, and rate limits** (`gateway/internal/feature/behaviour`)
- **Currently supported per-website settings:**
  - Caddyfile: `rules { crs detect }` in the `schild { … }` of the site block sets the state of `crs`, `crowdsec` or `local` for that website (overrides the gateway state; cannot turn on a globally `off` repository). Two site blocks of one website that name different states are refused.
  - Runtime / APIs: access lock & maintenance, crawler policy, browser verification (`human-check`), rule exceptions, website own IPs, website manual blocks (the last two via Integration API).
- **Declarative cluster routes (`ClassRoutes`, `/api/v0/routes`):**
  - Dashboard API creates/updates/deletes routes (`upstream` ≤256 B, encoded route ≤32 KiB) replicated as signed `routes` cluster records and dynamically appended to the running Caddy configuration without restart. On host collision between two nodes, the earlier HLC record wins deterministically.
  - Each gateway keeps its routes in the table `dynamic_routes` of its `schild.db`. A `routes.json` of an older version is not read.
  - A route is always behind Schild. A call with `schild: false` is refused (`400 route_rejected`); such a route that is stored or comes from the group is held and handed on, not served, and named in the log. A website without Schild is a site block with `schild off` in the Caddyfile.

## 3. Interfaces & Configuration

- **Caddyfile:** `schild`, `schild { name <website> }`, `schild { rules { <repo> off|detect|block } }`, `schild off`.
- **Config (`schild.yaml`):** `upstream.site_hosts`. In Caddy's JSON: `apps.schild.modules.monitoring`, key `websites.max_tracked` (default `32`, max `4096`).
- **APIs:** Dashboard `GET /api/v0/websites`, `GET/PUT/DELETE /api/v0/routes`; Agent `GET /agent/v0/websites`; Integration `GET /integration/v0/website`.
- **Contracts:** [`contracts/website-scope.md`](../../contracts/website-scope.md), [`contracts/cluster.md`](../../contracts/cluster.md) (§4a, §5 `routes`), `contract/websites/`, `contract/routes/`.

## 4. Invariants & Acceptance Criteria

- **AC-1:** A setting, allowlist entry, block, or exception scoped to website A never alters request handling on website B.
- **AC-2:** Operator/agent manual blocks take precedence over website-scoped own IPs, while operator own IPs beat manual blocks and website own IPs beat website manual blocks and rate limits (`TestWebsiteScopeAllowlistPrecedenceAgainstManualBlocks`).
- **AC-3:** Where Schild goes by the `Host`, it finds the same site block as Caddy's own matcher across fuzzed inputs (`FuzzResolveFollowsCaddy` in `gateway/internal/core/caddy_config`).
- **AC-4:** A route with `schild: false` is never served, whether a call, `schild.db` or the group brings it (`TestARouteWithoutSchildIsNotServed`).
- **AC-5:** A site block with neither a host nor a name next to a host of two websites: the config is refused at a start and at a reload, and with a `name` in that block it loads (`TestNameOfAWebsite`, `TestIngressReloadRefused`).

## 5. Known Gaps & Non-Goals

- Declarative `sites[]` list in `schild.yaml` (`unknown_host: reject`, `redirect_aliases: 308`) is not built; websites come from the Caddyfile.
- General per-website settings (`behaviour.block_scope`, per-website scenario thresholds, per-website `rate_limits` by website ID instead of single `Host`, per-website `privacy` erasure) and v2 cluster records are not built yet.
- Dashboard UI does not yet expose CRUD for website-scoped own IPs or website-scoped manual blocks (Integration API only).

## 6. Code & Verification Map

- **Implementation:** `gateway/internal/core/caddy_config/` (`websites.go`, `derive_websites.go`: the websites of a Caddyfile), `gateway/internal/core/modules/websites.go` (`WebsitesOfConfig`), `gateway/internal/feature/monitoring/impl/website_slots.go` (the counters per website), `gateway/internal/feature/allowlist/impl/`, `gateway/internal/feature/blocked_addresses/` (module `schild.blocked_addresses`), `gateway/internal/feature/hot_path/impl/attribution/`, `gateway/internal/feature/dynamic_routes/` (module `schild.dynamic_routes`; `impl/stored_routes.go` reads and writes the table), `gateway/internal/feature/cluster/impl/routes.go`
- **Contracts:** `contract/websites/`, `contract/routes/`, `contracts/vectors/website-*`
- **Tests:** `gateway/internal/feature/hot_path/impl/request_path/humancheck_test.go`, `gateway/internal/core/caddy_config/websites_test.go` (`FuzzResolveFollowsCaddy`), `gateway/caddyplugin/stored_routes_test.go`, `gateway/internal/feature/dynamic_routes/impl/*_test.go`, `gateway/internal/core/routes*_test.go`, `gateway/internal/core/cluster_*routes*_test.go`
- **Related ADRs:** [`ADR-0006`](../adr/0006-content-addressed-rule-exceptions.md), [`ADR-0009`](../adr/0009-single-tenant-gateway-portal-api.md), [`ADR-0010`](../adr/0010-storeless-p2p-cluster.md)

---
id: FEAT-09
title: Access Lock & Maintenance Mode
domain: protection
status: partial
updated: 2026-12-24
summary: Protects entire websites or path prefixes with shared password and/or IP network rules (AND logic), provides a one-click maintenance mode, and disables proxy fail-open while locked.
---

# FEAT-09: Access Lock & Maintenance Mode

## 1. Purpose & Scope

Lets operators immediately lock down staging sites, admin panels, or websites with an unpatched vulnerability behind a shared password and/or allowed networks, or switch a website into a calm maintenance page (`503`) without editing backend code.

## 2. Behavior & Rules

- **Access lock (`contract/access`, `gateway/internal/feature/accesslock`):**
  - Scoped to a whole website (`site`) or specific path prefixes (`paths`, covering all subpaths beneath each configured prefix).
  - Conditions use strict **`AND` logic**: every configured condition (shared Argon2id password, explicit IP/CIDR addresses, operator own networks) must hold; no automatic expiry (stays active until lifted).
  - Browser sign-in runs at `POST /.schild/access/login` with signed `HttpOnly` session cookies replicated across cluster nodes (`ClassLogins` / `ClassAccess`).
  - The hot path asks it before every other check (`gateway/internal/feature/hot_path/impl/request_path`, right after the lookup of country and allowlist) so nothing of a locked website reaches the backend or WAF without authorization.
- **Maintenance mode:** Independent switch per website alongside the access lock; serves a calm `503` maintenance page with optional custom message to visitors while still letting own networks through when configured.
- **Fail-closed lock file (`<storage>/access/active.json`):** Written at startup and on every lock/maintenance change so external front proxies (`schild front`, nginx/Caddy templates) refuse fail-open (`503`) whenever any lock is active or the marker file is unreadable.
- **Reload safety:** while a website has an access lock or the maintenance mode, `schild reload` refuses every change of how it is served: its own site blocks, a block that shares a name with it (a wildcard host, the block without a host), the settings of its server and the TLS settings for its names. So a website that is gone, has another name or says `schild off` is refused too. The check reads the locks from `schild.db`; when it cannot read them, or `schild.db` is missing, the reload is refused. A lock that is set while a reload runs waits until the reload is through. A lock holds for the requests of a named route as well. It also holds on the port of a site block with neither a host nor a name, which goes by the `Host` of the request: next to a host that two websites have, such a block is refused ([`FEAT-04`](websites-and-scope.md)). A config that does not come from Schild (no `--adapter schild`) is refused by a gateway that started with a Caddyfile from Schild. A Caddy built with `xcaddy` that runs a Caddyfile of its own refuses every reload while a lock or a maintenance mode is on.

## 3. Interfaces & Configuration

- **CLI:** `schild lock on WEBSITE [--path PATH]...`, `schild lock off WEBSITE`, `schild lock status`.
- **APIs:** Dashboard `GET/PUT/DELETE /api/v0/websites/{website}/access`, `PUT /api/v0/websites/{website}/maintenance`; Integration `GET/PUT/DELETE /integration/v0/access`, `PUT /integration/v0/maintenance` (`access:write`).
- **Contracts:** [`contracts/access-gate.schema.json`](../../contracts/access-gate.schema.json), `contract/access/`.

## 4. Invariants & Acceptance Criteria

- **AC-1:** Requests to a locked path or any subpath beneath it cannot reach the backend without satisfying all configured conditions (`AND`).
- **AC-2:** While an access lock is active or `<storage>/access/active.json` is unreadable, `schild front` returns `503` instead of failing open (`TestFailOpenOnlyOnRefused`).
- **AC-3:** `schild reload` refuses a Caddyfile that drops, unprotects or changes a route of a website with an active access lock or maintenance mode.
- **AC-4:** A lock that is set while a reload runs waits until the config is swapped, and holds afterwards (`TestALockWaitsForTheReload`).

## 5. Known Gaps & Non-Goals

- On the port of a site block with neither a host nor a name an exact host beats a wildcard. With the websites `*.example` and `a.example` on different ports, a lock on `*.example` does not hold for `a.example` there: it counts for the website `a.example`. Read in the code, not tested.
- Personal named user accounts, invite links, and a dedicated access-login history UI are not built (only shared password + Prometheus counter `schild_access_logins_total`).
- Declarative `protect[]` / `access_rules` in the Caddyfile and Agent API access-lock endpoints are not built.

## 6. Code & Verification Map

- **Implementation:** `gateway/internal/feature/accesslock/impl/` (the Caddy module `schild.accesslock`; a build without it closes no website), `gateway/internal/feature/accesslock/called_from_hot_path.go` (what the hot path asks it; `impl/access_page/` has the pages), `gateway/internal/feature/accesslock/impl/for_caddy_config.go` with `impl/served_routes/` (a reload keeps the routes of a locked website), `gateway/internal/core/modules/reload.go` (`PausesChangesDuringReload`), `gateway/internal/feature/accesslock/impl/command_lock.go`, `dashboard/apps/client-dashboard/src/views/WebsiteAccessView.vue`
- **Contracts:** `contract/access/`, `contracts/vectors/access-gate/`
- **Tests:** `gateway/internal/feature/accesslock/{caddymodule,impl,impl/access_page,impl/served_routes}/*_test.go`, `gateway/internal/feature/hot_path/impl/request_path/access_test.go`, `gateway/caddyplugin/lockedsites_test.go`, `gateway/internal/host/failopen/*_test.go`
- **Related ADRs:** [`ADR-0003`](../adr/0003-bounded-waf-and-fail-closed.md), [`ADR-0009`](../adr/0009-single-tenant-gateway-portal-api.md)

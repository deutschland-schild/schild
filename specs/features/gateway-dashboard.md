---
id: FEAT-12
title: Embedded Gateway Dashboard & Privacy Tools
domain: platform
status: live
updated: 2026-12-24
summary: Serves an embedded German Vue 3 SPA on its own local/TLS-1.3 listener with Argon2id auth, CSRF/Host hardening, website-first navigation, live SSE events, and GDPR Art. 15/17 IP tools.
---

# FEAT-12: Embedded Gateway Dashboard & Privacy Tools

## 1. Purpose & Scope

Gives operators a calm, zero-setup German web interface (`du`-form) compiled straight into the `schild` binary (`//go:embed` in `gateway/feature/dashboard/internal/webui`) for inspecting traffic, triaging incidents, managing rules/exceptions/blocks/access/crawlers/human-check, viewing cluster servers, and handling GDPR data requests.

## 2. Behavior & Rules

- **Listener & TLS security (`ADR-0007`):**
  - Default bind: `127.0.0.1:8788` (loopback only, reached via SSH tunnel).
  - Binding to a specific non-loopback address (e.g. VPN interface) **requires** TLS 1.3 via `dashboard.tls` (`tls <cert_file> <key_file>`).
  - Wildcard plain-HTTP binds (`0.0.0.0` / `[::]`) are refused unless `SCHILD_DASHBOARD_ANY_INTERFACE=1` is set.
  - DNS-rebinding guard: requests with a `Host` other than `localhost`, an IP, listen host, or `dashboard.allowed_hosts` return `403`.
- **Authentication & hardening:**
  - Single `admin` role. First password setup requires the one-time setup code logged at startup (`schild dashboard setup-code` while unset; `schild dashboard reset-password` wipes users/sessions via local control socket and prints a fresh code). The code outlives a reload and ends with the first password, also one that arrives from the group. Both commands work while the dashboard is switched off, and a build without the module has neither.
  - Argon2id (`m=19 MiB, t=2, p=1`), `schild_session` `HttpOnly; SameSite=Strict` cookie, `X-CSRF-Token` + `Origin` check on every mutation, 5 failed logins / 15 min per address, strict CSP (`default-src 'self'`, `frame-ancestors 'none'`).
  - Settings mutations persist in `schild.db` and take effect immediately without restart. Each module keeps its own (`retention_runtime_config_v1`, `behaviour_runtime_config_v1`, `waf_runtime_config_v1`). A value set in the Caddyfile is fixed and shown as such; a change of it answers 409 `config_limit`.
- **Navigation IA (`dashboard/apps/client-dashboard`):** Website-first switcher (*Alle Websites*, per-website *Zugriffe / Ereignisse / Zugriffsschutz / KI-Crawler / Browser-Prüfung*, *Server*, *Cluster › Übersicht & Server-Checks*, *Regeln*, *Sperren*, *Eigene IPs*, *Einstellungen › Allgemein / Was gilt wo / Datenschutz / Protokoll*).
- **Builds without a module:** the session names the modules of the build (`Session.modules`). A page or card whose module is missing (`accesslock`, `agent_api`, `allowlist`, `audit_log`, `behaviour`, `crawlers`, `events`, `humancheck`, `server_check`, `settings_introspection`, `waf`) stays in the menu and says that the module is missing and that stored settings have no effect. It offers no switches.
- **Which value applies where (RFC-0182, module `schild.settings_introspection`):**
  - The page *Was gilt wo* lists every setting with its value and its source: `caddyfile`, `dashboard` or `default`. In a cluster it shows them for every gateway, the differences first. What every gateway has for itself, such as `node_name`, has a section of its own.
  - Without a cluster the page shows the settings as a Caddyfile, first only what is not the default. A setting that blocks less than the default is marked. A click on a line shows what it does, the default and where to change it, with the texts of `docs/gateway/05-caddyfile.md`, which the build of the dashboard reads. The websites and the options of Caddy follow in the same form.
  - A gateway that does not answer within 2 s, or runs an earlier release, is "keine Auskunft". The page never says that it has the same settings.
  - Below a control stands on which gateway a change has no effect because its Caddyfile sets the value. The gateways are asked for it only while the configuration of one differs.
  - Of the websites and the options of Caddy only listed fields are shown. Everything else, and the headers, resource attributes and user name of the export, says only "same" or "different". Of a URL only the scheme, the host and the port are shown. A value from `{$NAME}` is already replaced and cannot be told from any other.
- **GDPR Art. 15/17 & incident export:** Search, export, and delete all visitor records by IP across events, incidents (unless `keep_incidents`), sessions, allowlist, request ring, and cluster peers (`ClassErasure`). Note: `audit.db` is intentionally untouched by visitor IP erasure. Incident export (`POST /api/v0/incidents/{incident}/export`) writes `schild.incident.exported.v1`.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { dashboard [<listen>|off] { … } }`):** listen address (default `127.0.0.1:8788`), `session_ttl` (`5m` to `24h`, default `12h`), `allowed_hosts`, `tls <cert_file> <key_file>`. A change needs a reload. A setting out of its limits refuses the config.
- **CLI:** `schild dashboard setup-code`, `schild dashboard reset-password`.
- **API & Contract:** [`contracts/api/client-dashboard.openapi.yaml`](../../contracts/api/client-dashboard.openapi.yaml) (`/api/v0`, cursor pagination, RFC 9457 problem details, SSE live stream).

## 4. Invariants & Acceptance Criteria

- **AC-1:** Non-loopback dashboard binds without `dashboard.tls` are rejected when Caddy loads or validates the config; wildcard binds without TLS require `SCHILD_DASHBOARD_ANY_INTERFACE=1`. No website, `health`, `agent_api.listen` or `integration_api.listen` has the address of the dashboard: the adapter checks against the default address, and the load, a reload and `caddy validate` check against the real one.
- **AC-2:** Every mutating `/api/v0` endpoint requires valid session + `X-CSRF-Token` + `Origin` check and is covered by `contracts/audit-actions.json`.
- **AC-3:** Dashboard builds, typechecks, lints, unit tests, and Playwright mock E2E tests pass in CI (`cd dashboard && pnpm check && pnpm --filter @schild/client-dashboard test:e2e`).
- **AC-4:** No secret of the Caddyfile is in the answer of `getSettingsIntrospection` or in the answer to another gateway, and a difference in one shows as a difference (`gateway/feature/settings_introspection/internal/settings_of_caddy_test.go`, `test/group_test.go`).
- **AC-5:** Every setting of the reference `docs/gateway/05-caddyfile.md` is in the list (`gateway/caddyplugin/standard/caddyfile_reference_test.go`).

## 5. Known Gaps & Non-Goals

- Multi-user RBAC (read-only role), OIDC/passkey login, and the Inbox / Posteingang start-page redesign (`InboxDraftView.vue` exists in dev/mock mode only) are not shipped.
- On cluster deployments, the topbar `NodeFilter` currently renders on gateway-wide pages in addition to website pages (`dashboard/apps/client-dashboard/src/App.vue`).

## 6. Code & Verification Map

- **Implementation:** the module `schild.dashboard`: `gateway/feature/dashboard/` (what other modules add, and the check of the address), `dashboard/internal/` (`DashboardService`; `login.go`, `sessions.go` and `host_check.go` decide who gets in, `host_commands.go` answers `schild dashboard` in the running gateway, `for_cluster.go` shares accounts and sessions with the group, one more file for each subject of the API), `dashboard/webui/` (embedded UI), `dashboard/caddymodule/` (registration; a build without it has no dashboard), `dashboard/config/` (settings, defaults and checks), `dashboard/internal/dashboard_access/` (setup code and reset), `dashboard/internal/dashboard_tables/` and `dashboard/internal/stored_accounts/` (accounts and sessions in `schild.db`), `gateway/feature/dashboard/pages.go` (`Pages` for the agent API and the integration API), `gateway/feature/*/{internal,impl}/for_dashboard_api.go` (the endpoints other modules bring), `dashboard/apps/client-dashboard/`, `dashboard/packages/{ui,app-kit}/`
- **Contracts:** `contracts/api/client-dashboard.openapi.yaml`, `contract/apispec/`
- **Tests:** `gateway/feature/dashboard/internal/{,dashboard_access/}*_test.go`, `gateway/internal/core/{dashboard_module,dashboard_tls}_test.go`, `dashboard/` Vitest + Playwright E2E
- **Related ADRs:** [`ADR-0007`](../adr/0007-separate-listeners-and-auth-models.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md), [`ADR-0015`](../adr/0015-static-single-binary-and-embedded-ui.md), [`ADR-0009`](../adr/0009-single-tenant-gateway-portal-api.md)

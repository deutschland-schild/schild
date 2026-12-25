---
id: FEAT-16
title: Audit Log, Host Server Check & Packaging
domain: platform
status: partial
updated: 2026-12-24
summary: Records every administrative change and login in a dedicated audit.db, runs read-only host security checks (schild check) with cluster sync, and ships CI-signed Docker, tarball, and Debian/Ubuntu packages.
---

# FEAT-16: Audit Log, Host Server Check & Packaging

## 1. Purpose & Scope

Combines operational accountability (tamper-checked audit log), proactive host hardening (`schild check`), and reproducible distribution artifacts (Docker images, static tarballs, signed `.deb` packages and apt repository).

## 2. Behavior & Rules

- **Audit log (`contracts/audit.md`, `gateway/internal/feature/audit_log`):**
  - Records every mutating call and sign-in across Dashboard, Agent API, Integration API, CLI, and config/Caddyfile reloads in a dedicated `audit.db` (plus `audit_outbox` in `schild.db`).
  - Sequential per-log IDs (`<16-hex-log>-<k|a|r>-<seq>`); `schild audit check` detects manual deletions/gaps. Failed logins never log typed usernames.
  - Kept for `audit_log.keep_days` (default `365`, configurable up to `unlimited`); excluded from operational disk-budget eviction (raises `audit_size` hint at `1 GiB`; optional `audit_log.stream` NDJSON mirror).
  - The log is the Caddy module `schild.audit_log`. A build without it makes every change without an entry, and the entries of host commands stay in `audit_outbox`.
  - Closed action catalogue (`contracts/audit-actions.json`) enforced by `TestAuditActions` against all registered API routes and CLI subcommands.
- **Read-only host server check (`contracts/host-check.md`, `gateway/internal/feature/servercheck/host_check`, `gateway/internal/feature/servercheck`):**
  - `schild check` inspects distribution EOL, kernel, pending security updates (`apt`/`dnf` read-only cache as `nobody`), open ports, IPv4/IPv6 firewall, SSH config/failures, TLS cert expiry, runtime/CMS versions (`WordPress`, `TYPO3`, `Laravel`, `Nextcloud`), and log hygiene (Docker/journald/logrotate). Never modifies host state outside its report directory (`keep_reports`, default 30).
  - The gateway shows the reports without an entry in the config: the module `schild.servercheck` runs in every build that has it. Its settings lie in Caddy's JSON at `apps.schild.modules.servercheck`, not in `schild.yaml`.
  - `schild check install` installs systemd service/timer/path units (`"Jetzt prüfen"` trigger via `SCHILD_HOST_CHECK_TRIGGER`).
  - Operators accept findings (`POST /api/v0/hosts/{id}/findings/accept`); in a cluster, gateway reports and `host_accepted` entries sync across all nodes (`Cluster › Server-Checks`).
- **Release packaging (`.github/workflows/release.yml`, `gateway/deploy/release/`):**
  - Builds Linux `amd64`/`arm64` distroless containers, tarballs, and Debian 12/13 & Ubuntu 22.04/24.04 `.deb` packages + signed apt repository (no unrequested restart on `apt upgrade`), with cosign signatures, SHA-256 checksums, provenance attestations, and SBOMs.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { audit_log { … } }`):** `keep_days` (a reload changes it), `stream` (needs a restart).
- **Config (Caddy's JSON, `apps.schild.modules.servercheck`):** `report_dir`, `keep_reports`, `agents.*` (refused, see section 5).
- **CLI:** `schild audit [--website] [--token] [--action] [--since] [--json]`, `schild audit check`, `schild check [...]`, `schild check install|uninstall`.
- **APIs:** Dashboard `GET /api/v0/audit`, `/api/v0/hosts*`; Agent `GET /agent/v0/audit`; Integration `GET /integration/v0/changes`.
- **Contracts:** [`contracts/audit.md`](../../contracts/audit.md), [`contracts/audit-actions.json`](../../contracts/audit-actions.json), [`contracts/host-check.md`](../../contracts/host-check.md).

## 4. Invariants & Acceptance Criteria

- **AC-1:** `TestAuditActions` fails CI if any mutating Dashboard, Agent, or Integration API route is missing from `contracts/audit-actions.json`.
- **AC-2:** `schild check` executes only allowlisted read-only commands and never modifies host files outside `servercheck.report_dir` (`readonly-proof`).
- **AC-3:** CI `image` job verifies `-tags release` binaries, container smoke tests, tarball contents, and `.deb` install/upgrade across Debian 12/13 and Ubuntu 22.04/24.04.

## 5. Known Gaps & Non-Goals

- `config.apply` covers `schild.yaml` and the Caddyfile. A change of the settings of a module in Caddy's JSON leaves no entry yet.
- **`schild-agent` (remote app-VM host checks)** is built only with `--build-arg AGENT=1` and refused by release gateways: the module checks `servercheck.agents` for every config, at a start, a reload and in `schild preflight`, also while the server check is off.
- Several non-SQLite writes (manual/agent blocks, distributed wave end, host-check ops, request-ring erasure) record audit entries immediately after the state mutation rather than inside one SQLite transaction (`contracts/audit.md` §11); rule-exception `cause` links and per-website audit timelines are not built yet.
- Apt `Release` file does not yet include a `Valid-Until` header; `dnf`/RPM packages are not built yet.

## 6. Code & Verification Map

- **Implementation:** `gateway/internal/feature/audit_log/` (what the other features write with), `gateway/internal/feature/audit_log/outbox/` (the entry in one transaction with its change), `gateway/internal/feature/audit_log/impl/` (`audit.db`, `schild audit`, `config.apply`), `gateway/internal/feature/audit_log/caddymodule/` (Caddy module `schild.audit_log`), `gateway/internal/core/modules/applied_config.go`, `gateway/internal/feature/servercheck/host_check/`, `gateway/internal/feature/servercheck/` (the module `schild.servercheck`, its settings in `config/`, registered in `caddymodule/`, with its dashboard endpoints in `impl/for_dashboard_api.go`, which show the `CheckedHosts` of `checked_hosts.go`; the operating system it tells the monitoring is in `impl/for_monitoring.go`; what it shares with the group is in `impl/for_cluster.go`), `gateway/internal/feature/servercheck/host_setup/`, `gateway/internal/feature/servercheck/impl/command_check.go`, `gateway/deploy/release/`
- **Contracts:** `contract/audit/`, `contract/hostcheck/`, `contracts/vectors/{audit,host-report,agent-report,agent-enrolment,agent-ack}/`
- **Tests:** `gateway/internal/feature/audit_log/impl/*_test.go`, `gateway/internal/feature/audit_log/test/audit_log_module_test.go`, `gateway/internal/feature/servercheck/host_check/*_test.go`, `gateway/internal/feature/servercheck/{config,caddymodule,impl}/*_test.go`, `gateway/caddyplugin/standard/servercheck_test.go`, `gateway/internal/feature/servercheck/test/*_test.go`, `gateway/internal/feature/dashboard/impl/hosts_test.go`, `.github/workflows/ci.yml` (`image`)
- **Related ADRs:** [`ADR-0011`](../adr/0011-forward-only-migrations-and-disk-budget.md), [`ADR-0012`](../adr/0012-release-build-hardening.md), [`ADR-0015`](../adr/0015-static-single-binary-and-embedded-ui.md)

---
id: ADR-0015
title: Single Static Go Binaries (CGO_ENABLED=0), Pure-Go SQLite, and Embedded Vue Dashboards
scope: cross-cutting
status: accepted
date: 2026-10-26
supersedes: ""
summary: Ships schild, schild-agent, schild-lab, and schild-relay as self-contained static Go binaries with pure-Go SQLite/bbolt and //go:embed Vue dashboards — zero external DB or runtime dependencies.
---

# ADR-0015: Single Static Go Binaries (`CGO_ENABLED=0`), Pure-Go SQLite, and Embedded Vue Dashboards

## Context

Schild targets small organizations, agencies, and hosters running on everything from a €5 Debian VPS to distroless Linux containers across `amd64` and `arm64`. Requiring external PostgreSQL, Redis, Node.js, or glibc/cgo dynamic libraries increases operational failure modes, complicates cross-compilation, and raises the barrier to self-hosting.

## Decision

1. **Static `CGO_ENABLED=0` binaries:** All released binaries (`schild`, `schild-agent`, `schild-lab`, `schild-relay`) compile statically with `CGO_ENABLED=0` and run on `gcr.io/distroless/static-debian13:nonroot` or plain Linux hosts without runtime shared-library dependencies.
2. **Embedded pure-Go local storage:** Shipped gateway state uses pure-Go SQLite (`modernc.org/sqlite`, WAL mode) across `schild.db` (events, blocks, config overlay), `metrics.db` (monitoring rings), and `audit.db` (immutable operator audit log, exempt from the operational disk cap per [ADR-0011](0011-forward-only-migrations-and-disk-budget.md)). The test-lab `schild-lab` prototype uses pure-Go `bbolt` (`store.db`) plus a local segment log (`queue/`). No external database server is required.
3. **Embedded Vue dashboards via `//go:embed`:** The Vite-built Vue 3 dashboards (`dashboard/apps/client-dashboard`, `dashboard/apps/lab-dashboard`) are embedded directly into `gateway/internal/webui/dist/` and `lab/internal/webui/dist/` (`mise run //dashboard:build` locally, multi-stage build in CI). Assets use relative paths (`base: './'`) and zero data-URI inlining to satisfy strict `'self'` CSP headers.
4. **Separate minimal `schild-agent` binary:** Host-check agents on application VMs compile as a standalone binary linking zero proxy, WAF, Caddy, or dashboard code.

## Consequences

- **Positive:** Trivial single-file upgrades and Debian `.deb` packages, deterministic cross-arch CI builds (`linux/amd64`, `linux/arm64`), minimal attack surface in distroless containers, and dashboards always version-locked to their backend API.
- **Trade-offs:** Pure-Go SQLite has lower write throughput than cgo/Postgres — mitigated structurally by keeping all SQLite writes asynchronous and off the HTTP hot path ([ADR-0002](0002-no-sync-storage-in-hot-path.md)).
- **Enforcement:** Enforced by `.github/workflows/release.yml`, `gateway/Dockerfile` (`CGO_ENABLED=0` + distroless), and `dashboard/packages/app-kit/vite-config.ts` (`base: './'`, `assetsInlineLimit: 0`).

## Alternatives Considered

- **cgo SQLite (`mattn/go-sqlite3`) or DuckDB:** Breaks simple cross-architecture static builds, complicates distroless packaging, and introduces native memory-safety surface.
- **External Postgres + separate frontend container:** Adds network hops, secrets, backup coordination, and RAM overhead for single-server deployments.

## Related

- Feature Specs: [`FEAT-01`](../features/ingress-and-proxy.md), [`FEAT-12`](../features/gateway-dashboard.md), [`FEAT-16`](../features/audit-log-and-server-check.md)
- Related ADRs: [`ADR-0002`](0002-no-sync-storage-in-hot-path.md), [`ADR-0011`](0011-forward-only-migrations-and-disk-budget.md), [`ADR-0012`](0012-release-build-hardening.md)

## Notes

- **2026-12-24:** The dashboard is embedded in `gateway/internal/feature/dashboard/webui/dist/`, no longer in `gateway/internal/webui/dist/`. The changed settings in `schild.db` are no single config overlay any more: each module keeps its own. The decision stands.

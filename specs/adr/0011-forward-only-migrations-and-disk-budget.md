---
id: ADR-0011
title: Forward-only schild.db migrations with backup and bounded operational disk budget
scope: gateway
status: accepted
date: 2026-11-10
supersedes: ""
summary: Operational storage (schild.db, metrics.db, requests, tmp) enforces explicit size caps and disk-budget preflight checks, schild.db upgrades forward-only with a VACUUM INTO backup, and audit.db stays outside the size cap.
---

# ADR-0011: Forward-only schild.db migrations with backup and bounded operational disk budget

## Context

Unbounded log/event databases silently fill root partitions on small VPS instances and crash host applications. At the same time, botched schema upgrades can corrupt operator settings, while security audit trails must not be evicted by an attacker flooding traffic events.

## Decision

1. **Forward-only `schild.db` migrations with mandatory backup (`gateway/internal/store/migrate.go`):**
   - Only `schild run` migrates `schild.db` at startup inside a single transaction; CLI subcommands refuse an unmigrated database rather than mutating it.
   - Before upgrading an existing `schild.db`, `schild run` writes a `VACUUM INTO` backup (`schild.db.backup-v<N>`); if the backup fails (e.g. insufficient disk space), startup aborts safely without touching the database.
   - Older binaries refuse newer database schema versions.
   - `metrics.db` recreates cleanly on layout change (aggregates only); `audit.db` creates tables idempotently.
2. **Explicit operational disk budget (`contract/storage`, `gateway/internal/platform/diskbudget`):**
   - `schild preflight` and `schild run` compute worst-case disk usage across `schild.db` (`retention.max_size_mb` + 10% + WALs), `metrics.db` (`MetricsBoundBytes`), `monitoring.requests.max_size_mb`, and `tmp/`, and refuse startup if the budget exceeds filesystem capacity.
   - Runtime checks raise `storage_budget` and `disk_fill_projection` (<14 days left) health hints.
   - When `schild.db` hits `retention.max_size_mb`, eviction follows strict priority: agent call log first, then oldest unremarkable events, preserving active blocks and settings.
3. **Audit log isolated from operational eviction (`contracts/audit.md`):**
   - `audit.db` is stored separately, has **no size cap** (excluded from the operational disk budget; raises `audit_size` hint at `1 GiB`), and retains change entries for `audit.keep_days` (default `365`, configurable up to `unlimited`) so traffic floods cannot erase administrative history.

## Consequences

- **Positive:** Predictable disk footprint on small servers, safe rollbacks via backup file, and tamper-resistant audit retention independent of traffic volume.
- **Trade-offs:** Upgrading a large `schild.db` temporarily requires free disk space roughly equal to the database size for the backup copy.
- **Enforcement:** `storage-bounds` golden vectors (Go + Python), `gateway/internal/store/migrate_test.go`, `gateway/internal/platform/diskbudget`.

## Alternatives Considered

- **Downward (reversible) migrations:** Rejected because lossy schema evolutions rarely reverse cleanly; a full pre-upgrade `VACUUM INTO` backup is simpler and more reliable for rollback.
- **Capping `audit.db` inside `retention.max_size_mb`:** Rejected because a high-volume attack or noisy API caller could overwrite administrative audit evidence.

## Notes

- **2026-12-24:** The code moved with [RFC-0174](../rfcs/0174-minimal-core-hot-path-module.md); the decision stands. `schild.db` belongs to the module `schild.storage`: the migrations are in `gateway/feature/storage/store/migrate.go`, the disk budget in `gateway/feature/storage/internal/diskbudget`.
- **2026-12-26:** The tables of every feature have a version of their own ([RFC-0153](../rfcs/0153-schild-core-caddy-module.md), section 3). A feature registers its tables and their migrations (`gateway/feature/storage/table_definitions`), and the table `tables_of_features` in `schild.db` holds the version of each. The schema version of the file (`user_version`, from 6 on) counts only for the tables of the storage itself. Everything above still holds: one backup, one transaction, forward only, only `schild run` upgrades. A file of version 1 to 5 is converted once, in the same transaction, by a fixed list of what these files contain. A build that lacks a feature leaves its tables and their version alone. A build whose version of a feature is older than the file refuses the file and names the feature. An upgrade of a feature alone does not change the number in the name of the backup, so it replaces the backup before it.

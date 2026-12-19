---
id: ADR-0000
title: Baseline architectural invariants (from legacy D01–D115)
status: accepted
date: 2026-12-19
supersedes: ""
summary: Distills the enduring architectural invariants carried forward from the archived v0–v0.6 decision log into one readable reference.
---

# ADR-0000: Baseline architectural invariants (from legacy D01–D115)

## Context

Between October and December 2026, Schild's early prototype and alpha decisions were recorded chronologically in a single file (`contracts/DECISIONS.md`, `D01`–`D115`, archived at [`docs/archive/decisions-legacy.md`](../archive/decisions-legacy.md)). That log grew to 344 KB and mixed timeless architecture rules with temporary prototype notes and superseded drafts.

New contributors and AI agents need a single, concise reference of the **invariants that still govern the codebase today**.

## Decision

The following invariants remain binding across the repository until explicitly changed by a new ADR (`ADR-0001`+):

### 1. Contracts & Verification
- **Contracts first (`D06a`, `D07`, `D08`, `D09`):** Interfaces, configs, APIs, events, and cluster records are specified in `contracts/` (JSON Schema 2020-12, OpenAPI 3.1, golden vectors) and verified independently by Go (`contract/`) and Python (`contracts/tools/crosscheck.py`) via `make contracts-test`. Strict JSON (no duplicate keys, portable regex only) and stable error codes apply everywhere.
- **Release builds reject test keys and ignore test switches (`D05`, `D18`, `D77`):** Release binaries (`-tags release`) refuse `TEST ONLY` keys, test CAs, and `profile: test` at startup, and ignore development/test switches (`SCHILD_ALLOW_TEST_KEYS`, `SCHILD_HOST_AGENTS`, etc.) rather than honouring them.

### 2. Request Hot Path & Runtime Safety
- **No synchronous storage in the request path (`D14`, `D38`):** SQLite (`store`) is never written synchronously while serving visitor traffic. Events, incidents, and metrics flow non-blocking to background workers.
- **Bounded work & fail-closed WAF (`D15`, `D41`, `D44`–`D46`, `D60`):** `internal/gate` bounds concurrent WAF evaluations (`EvalLimits`) and body bytes, while `internal/connlimit` bounds open connections pre-TLS at the listener layer. Timeouts return `503` (with the waiting page where configured) rather than passing uninspected traffic; fail-open applies only in proxy mode (`schild front` / external front proxy) on `connection_refused` when no access lock is active (`D71`), never in standalone ingress mode.
- **Zero-downtime runtime updates (`D73`, `D106`):** WAF instances, rule repositories, and runtime overlay settings swap atomically (`atomic.Pointer`) without dropping in-flight requests. Caddyfile reloads (`D106`) reload live on Linux via `SO_REUSEPORT` BPF socket preservation and a 500 ms drain window; edits to `schild.yaml` still require a restart (`D78`).
- **Rule repositories behind one interface (`D73`, `D80`):** OWASP CRS, CrowdSec Hub, and operator rules share one repository abstraction with per-repository `off`/`detect`/`block` state. Operator rules cannot disable the rule engine or request body inspection.
- **SecLang allowlist (`D10`):** Distributed/untrusted SecLang rules must pass the strict allowlist validator (`contract/seclang`) with zero macros, no IP/host targeting, and catch-all checks.

### 3. Security, Privacy & Trust Boundaries
- **Separate listeners per purpose (`D20`, `D33`, `D103`, `D107`):** Proxy/ingress traffic, Dashboard API (`/api/v0`, cookie + CSRF), Agent API (`/agent/v0`, bearer token + scopes), and Integration API (`/integration/v0`, portal key → short website session) use separate listeners and auth models.
- **Data minimization at the operator boundary (`D02`, `D14`, `D49`, `D72`, `D99`):** Inside the operator's own trust boundary (local gateway, dashboard, agent API per `D99`, and integration API with `addresses:full` per `D107`), full visitor IPs are allowed locally with bounded retention (`D38`; note that `audit.db` follows `audit.keep_days` up to `unlimited` per `D108`). Anything leaving the operator's boundary (federated labs/relays, currently outside `gateway/` per `D72`) carries only keyed pseudonyms and coarse network classes (`/24`, `/48`) — never raw visitor IPs.
- **Single-tenant gateway; hoster portals integrate via API (`D107`):** Gateways have no customer logins or multi-tenant RBAC. Hosters and agencies surface per-website views and exceptions inside their own portals via the Integration API.
- **Website scope overrides gateway defaults (`D110`):** Scoped website rules (`websites.<id>.rules.*.state`), website own IPs (`website_allowlist_v1`), and website manual blocks (`website_blocks_v1`) override gateway defaults per website (with operator own IPs > operator/agent manual blocks > website own IPs > website manual blocks > automatic blocks). Cluster replication currently uses record version `1` (`contract/cluster`); broader per-website settings and v2 cluster records are not built yet.
- **Content-addressed rule exceptions (`D115`):** A rule exception is identified by the canonical hash of what it matches (not by a gateway-local SecRule number), allowing conflict-free merging across cluster nodes.

### 4. Storage, Operations & Clustering
- **Forward-only `schild.db` migrations with backup (`D75`):** Database migrations for `schild.db` run only at gateway startup, forward-only, creating a `VACUUM INTO` backup whenever a schema upgrade is needed (`metrics.db` recreates on schema change; `audit.db` creates tables idempotently).
- **Bounded disk usage (`D38`):** Local operational storage (`schild.db`, `metrics.db`, `requests/`, `tmp/`) enforces explicit size caps and retention windows; `audit.db` (`D108`) is excluded from the disk budget cap (raises a hint at `1 GiB`) and outlives short-lived traffic events (`audit.keep_days`, default 365 days or `unlimited`).
- **Storeless peer-to-peer gateway groups (`D105`, `D109`, `D111`):** Gateways form HA groups directly node-to-node via signed records (`contracts/cluster.md`) without an external store or quorum requirement (2 nodes form a valid group).
- **Cryptographic envelope & multi-operator trust for federated rules (`D01`, `D04`, `D11`):** In `contract/`, `lab/`, and `relay/`, network rule bundles and withdrawals use DSSE + Ed25519 with k-of-n signatures across distinct operators (`min_independent_operators >= 2`), monotonic versions, and strict rollback/equivocation checks (not consumed by `gateway/` since `D72`).

## Consequences

- **Positive:** Contributors and AI agents can read every binding architecture invariant in 3 minutes instead of parsing 344 KB of chronological history.
- **Negative / trade-offs:** Detailed historical rationale for a specific `Dxx` code still requires checking [`docs/archive/decisions-legacy.md`](../archive/decisions-legacy.md).
- **Enforcement:** Contract tests (`make contracts-test`), Go unit/race/fuzz tests (`make test`, `make gateway-race`), and code review against `ADR-*` documents.

## Alternatives Considered

- **Keep appending to `contracts/DECISIONS.md`:** Rejected because a single 350 KB file causes merge conflicts across parallel developers, mixes obsolete drafts with active rules, and degrades AI context quality.
- **Delete `D01`–`D115` outright:** Rejected because `Dxx` IDs are cited over 2,600 times in code comments and must remain traceable.

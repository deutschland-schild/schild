---
id: ADR-0013
title: Single-Binary Lab & Fleet Server with Strict Two-Zone Isolation
scope: lab
status: accepted
date: 2026-12-17
summary: Runs internal fleet management (fleet.db, private with visitor IPs) and the IP-free Lab core (store.db/queue) in one schild-lab binary with a one-way bridge, reusing the Gateway Agent API and unified RuleRepository.
---

# ADR-0013: Single-Binary Lab & Fleet Server with Strict Two-Zone Isolation

## Context

A federated Lab Server needs initial signals and day-1 operational value for agencies and operators managing multiple headless Schild Gateways. Requiring multi-operator PKI, peer co-signing, and public relays before an operator can manage their own gateways slows adoption and duplicates management infrastructure. At the same time, adding internal fleet management must never weaken the privacy boundary of the Lab core ([ADR-0008](0008-operator-boundary-data-minimization.md)) or introduce any runtime dependency into the gateway request path ([ADR-0002](0002-no-sync-storage-in-hot-path.md)).

## Decision

1. **Internal fleet first, federation cleanly on top:** `schild-lab` runs out of the box in internal mode (1 operator, 0 external peer labs, 0 relays) managing the operator's own headless gateways. External federation (`Verbund & Außen`) layers on top without rewriting storage or UI boundaries.
2. **One static binary (`CGO_ENABLED=0`), two isolated zones:**
   - **Fleet Zone (`fleet.db`, pure-Go SQLite, no cgo/DuckDB in v1):** private, operator-owned; holds attached gateways, groups, website metrics, events/incidents (including full visitor IPs within gateway retention), cross-gateway IP blocks, and internal fleet rules. Rebuildable via resync; never read by the Lab Zone or any external endpoint.
   - **Lab Zone (`store.db` bbolt + `queue/` segment log):** strictly IP-free and pseudonymous ([ADR-0008](0008-operator-boundary-data-minimization.md)). Aggregates `schild.signal/0.3` and signs rule bundles. External ingest, peer co-signing, and relay feeds stay off in internal mode.
3. **One-way human bridge (`Fleet → Lab`):** Promoting a fleet finding into a Lab rule candidate requires an explicit human action that extracts only a SecLang rule and IP-free metadata validated by `contract/seclang` ([ADR-0005](0005-seclang-allowlist-subset.md)). Visitor IPs, private hostnames, and IP blocks never cross into `store.db` or `queue/`.
4. **Reuse the Gateway Agent API (`127.0.0.1:8789`) — no second management API:** `schild-lab` connects to attached gateways over a pluggable transport (SSH local port forward with pinned host keys in v1) using host-issued single-scope bearer tokens (`export:read`, `agent:read`, `rules:write`, `exceptions:write`, and `fleet:blocks`). Trust roots and attach/detach stay local-only on each gateway.
5. **One `RuleRepository` consumer ([ADR-0004](0004-unified-rule-repositories.md)):** Gateways consume the operator's private Fleet repository (`1-of-1` signed) and later the federated Network repository (`k-of-n >= 2` independent operators) through the same verified `RuleRepository` interface.
6. **Hard isolation & Sybil guardrails:**
   - Gateway request handling has **0 ms** dependency on `schild-lab` (lab or tunnel outage leaves every gateway running with its last rules and active blocks).
   - Fleet sync and dashboard queries share no write lock or worker pool with lab ingest (`POST /v0/submit` stays `p99 <= 50 ms`).
   - One operator counts once in external federation regardless of how many gateways run behind their Lab Server.
7. **Unmistakable UX scope boundary:** Every screen in `lab-dashboard` displays a persistent scope indicator (`Eigenes Netz · privat`, `Eigenes Netz · ohne IPs`, and later `Nach außen · ohne IPs` / `Von außen · geprüft`) and separates `"Eigenes Netz"` from `"Verbund & Außen"` in navigation.

## Alternatives Considered

- **Separate Fleet Server binary + separate Lab binary:** Forces agencies to deploy and secure two management planes and two diverging dashboards for overlapping workflows.
- **Shared SQLite database for Fleet and Lab data:** Makes accidental IP leakage into external feeds or signals a single SQL query bug away.
- **Dedicated second management API on the gateway:** Duplicates auth, auditing, rate limiting, and OpenAPI maintenance already solved by `FEAT-13` (`gateway-agent.openapi.yaml`).

## Consequences

- **Positive:** Immediate day-1 operational value for multi-gateway operators; strict compile-time and storage-level separation between private IPs and IP-free lab state; zero gateway hot-path risk; clean upgrade path to external federation.
- **Trade-offs:** `schild-lab` maintains two independent storage engines (`fleet.db` + `store.db`) with independent disk budgets ([ADR-0011](0011-forward-only-migrations-and-disk-budget.md)), and cross-gateway IP propagation requires strict loop-prevention and allowlist guardrails (`RFC-0146`).

## Related

- Feature Specs: [`FEAT-13`](../features/agent-api.md), [`FEAT-17`](../features/federated-network-prototype.md)
- RFC: [`RFC-0146`](../rfcs/0146-internal-lab-fleet-server.md)
- Related ADRs: [`ADR-0002`](0002-no-sync-storage-in-hot-path.md), [`ADR-0004`](0004-unified-rule-repositories.md), [`ADR-0005`](0005-seclang-allowlist-subset.md), [`ADR-0007`](0007-separate-listeners-and-auth-models.md), [`ADR-0008`](0008-operator-boundary-data-minimization.md), [`ADR-0011`](0011-forward-only-migrations-and-disk-budget.md)

---
id: RFC-0146
title: Internal Lab & Fleet Server v1 (Two-Zone Fleet Management, Groups, and fleet:blocks)
status: implemented
tier: 3
area: lab
issue: ""
pr: "#146"
updated: 2026-12-31
summary: Adds private operator fleet management (fleet.db, gateway groups, auto/suggest block propagation, live SSE event ring, and lab-dashboard Fleet UI) to schild-lab while keeping the IP-free Lab Zone strictly isolated.
---

# RFC-0146: Internal Lab & Fleet Server v1 (Two-Zone Fleet Management, Groups, and `fleet:blocks`)

## 1. Problem & Goal

Agencies and operators running multiple headless Schild Gateways need one calm control plane to monitor websites, roll out expiring IP blocks across gateway groups, and manage their own signed SecLang rules — without standing up multi-operator PKI, peer co-signing, or public relays on day one.

This RFC specifies **Schild Lab Server v1 (internal mode)**: extending `schild-lab` with a strictly isolated private **Fleet Zone** (`fleet.db`) alongside the existing IP-free **Lab Zone** (`store.db` + `queue/`), reusing the existing Gateway Agent API (`127.0.0.1:8789`) and unified `RuleRepository` interface so external federation docks cleanly on top in v2 ([ADR-0013](../adr/0013-two-zone-lab-and-fleet-server.md)).

## 2. Scope & Non-Goals

- **In scope (v1 internal fleet):**
  - Two-zone storage split inside `schild-lab`: pure-Go SQLite `fleet.db` (private, rebuildable, per-gateway size cap) strictly separated from `store.db` + `queue/` (IP-free).
  - Gateway Agent API extension: scope `fleet:blocks` on `POST /agent/v0/blocks` (accepting `target.address`, mandatory TTL, and `origin_gateway`/`group_id` loop-prevention metadata) and lifting via `POST /agent/v0/incidents/{incident}/lift`.
  - Gateway groups (`off` | `suggest` | `auto` block propagation; `manual` | `auto_detect` | `auto_block` rule rollout) with strict guardrails (no auto-propagation of CGNAT/mobile/Tor or wide prefixes, local allowlist always wins, max 24 h default auto-TTL, loop prevention, one-click group undo).
  - Lab Dashboard `/api/v0/fleet/*` endpoints, live SSE fleet event ring + website monitoring metrics, and `lab-dashboard` Fleet UI (`"Gateways"` under `"Flotte"`).
  - Clickable UX prototype rendered automatically in Netlify Deploy Previews at `/preview/lab/` (zero compiled JS/font blobs committed in Git).
- **Explicitly out of scope (v2+):**
  - External federation with peer labs (`k-of-n` co-signing, `schild-relay`, public transparency log exchange — docks on top later).
  - Customer-facing multi-tenant logins and per-customer roles (`fleet.db` carries `tenant_id` defaulting to `'default'`).
  - DuckDB / Parquet analytical storage, OHTTP / Privacy Pass transport, embedded WireGuard/NetBird daemon, and AI exploit sandboxes.

## 3. Proposed Behavior & Interfaces

- **Affected Feature Specs:** [`FEAT-13`](../features/agent-api.md) (Gateway Agent API `fleet:blocks`), [`FEAT-17`](../features/federated-network-prototype.md) (Lab & Fleet prototype).
- **ADR:** [`ADR-0013`](../adr/0013-two-zone-lab-and-fleet-server.md) (Two-Zone Lab & Fleet Server architecture).
- **Contracts & Schemas:**
  - `contracts/api/gateway-agent.openapi.yaml` + `contract/agentapi/` (`ScopeFleetBlocks = "fleet:blocks"`, `BlockTargetName.Address`, `BlockRequest.OriginGateway`, `BlockRequest.GroupID`).
  - `contracts/agent-block.schema.json`, `contracts/events.schema.json`, `contracts/tools/crosscheck.py` (Go + Python dual crosscheck per [ADR-0001](../adr/0001-contracts-first-dual-crosscheck.md)).
- **Lab Dashboard HTTP API (`/api/v0/fleet/*`, strictly separate from IP-free Lab endpoints):**
  - Gateways, groups, manual/group blocks and lifts, live SSE fleet event stream, websites & monitoring summary.
- **UX Prototype & Navigation Boundary:**
  - Built dynamically in Deploy Previews at `/preview/lab/` from `dashboard/apps/lab-dashboard/src/prototype/LabFleetPrototype.vue` using shared `@schild/ui` components.
  - Persistent scope badge on every screen (`Eigenes Netz · privat` vs. `Eigenes Netz · ohne IPs`, preparing `Verbund & Außen` for v2).
  - IP block actions explicitly state *"Gilt nur in deinem Gateway-Netzwerk"*.

## 4. Acceptance Criteria

- **AC-1:** *Strict `fleet:blocks` scope enforcement.* Given a gateway agent token with `blocks:write`, sending `POST /agent/v0/blocks` with `target.address` is rejected (`403` / `400`); given a token with `fleet:blocks`, a valid IP block with TTL and reason succeeds, is locally audited, and respects local allowlists.
- **AC-2:** *Contracts dual crosscheck.* `mise run //contract:test:vectors` validates all golden vectors (including `fleet:blocks` scope rules) with 0 disagreements between Go and Python.
- **AC-3:** *Loop prevention & guardrails.* Given a gateway group with `block_propagation: auto`, a block carrying `origin_gateway` / `group_id` metadata never re-triggers propagation; CGNAT/mobile/Tor addresses and wide prefixes are never auto-propagated; target gateway allowlists always win.
- **AC-4:** *Two-zone storage isolation.* Zero visitor IPs, private hostnames, or `fleet.db` records ever enter `store.db`, `queue/`, or any IP-free Lab endpoint; wiping `fleet.db` leaves Lab keys and rule history intact.
- **AC-5:** *Outage & hot-path isolation.* Stopping or saturating `schild-lab` or its SSH tunnel has 0 ms impact on gateway request handling; heavy fleet sync or dashboard queries keep `POST /v0/submit` ack `p99 <= 50 ms`.
- **AC-6:** *Live Fleet UI & SSE.* `lab-dashboard` renders `"Gateways"` under `"Flotte"`, streams live fleet events via SSE, and passes `cd dashboard && pnpm check`.
- **AC-7:** *No committed prototype build blobs.* Zero compiled JS/CSS/WOFF2 prototype bundles live in `site/public/prototypes/`; Netlify Deploy Previews build `/preview/lab/` dynamically.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** Private visitor IPs remain strictly inside `fleet.db` under operator/agency AVV and mirror gateway retention, Art. 17 erasures, and IP truncation. Any future bridge to the IP-free Lab Zone extracts only validated SecLang rules and IP-free metadata.
- **Threat model (Tier 3):**
  - *Compromised Lab server / stolen token:* Blast radius is bounded by per-gateway single-scope tokens (revokable locally on the gateway via `schild token revoke`), mandatory block TTLs, local gateway allowlists (cannot lock out operator own IPs), and immutable local trust roots (fleet cannot change lab keys or detach rules).
  - *Propagation amplification / block storm:* Prevented by `origin_gateway`/`group_id` loop suppression, single-IP auto-propagation limit, CGNAT/mobile/Tor exclusion, and gateway-side block caps (`max_agent_blocks`, `block_writes_per_hour`).
  - *Cross-zone data leak:* Mitigated by separate DB handles (`fleet.db` vs. `store.db`), separate HTTP handler mounts (`/api/v0/fleet/*`), and automated leakage checks.
- **Kill criteria (human decision):** Any visitor IP or private fleet field reaching `store.db`/IP-free Lab APIs, any gateway request-path impact during lab outage, `POST /v0/submit` ack `p99 > 50 ms` under fleet sync, or acceptance of an unverified/invalid SecLang rule.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [x] Contract golden vectors (`mise run //contract:test:vectors`)
  - [x] Go unit tests (`go test -short ./contract/...`, `./lab/...`, `./gateway/feature/agent_api/...`)
  - [x] Dashboard checks (`cd dashboard && pnpm check`, `pnpm --filter @schild/lab-dashboard build:prototype`)
  - [x] Specs & static site build (`python3 scripts/check-specs.py`, `bash site/scripts/netlify-deploy-preview.sh`)
  - [x] System topology test (`PROFILE=t2-internal` with 2 headless gateways + 1 internal `schild-lab` — `tests/testlab/internal/fleet_e2e/t2_internal_test.go`)
- **Living Feature Specs updated:** [`FEAT-13`](../features/agent-api.md), [`FEAT-17`](../features/federated-network-prototype.md)
- **Concept docs updated:** [`docs/concept/21-architektur-v1.md`](../../docs/concept/21-architektur-v1.md) (section 1.1: direct federation vs. fleet mode)
- **ADRs created:** [`ADR-0013`](../adr/0013-two-zone-lab-and-fleet-server.md)

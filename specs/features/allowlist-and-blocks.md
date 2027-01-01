---
id: FEAT-10
title: Allowlists, Manual/Agent Blocks & Host nftables Firewall
domain: protection
status: partial
updated: 2027-01-01
summary: Manages operator and website own IPs, unified manual/agent/scenario blocks with cluster sync, and optional kernel-level nftables enforcement on ports 80/443 via schild firewall run.
---

# FEAT-10: Allowlists, Manual/Agent Blocks & Host nftables Firewall

## 1. Purpose & Scope

Prevents operators from ever locking themselves out, provides one unified list of all active IP blocks (from scenarios, dashboard manual bans, or agents), and optionally pushes active gateway blocks into Linux `nftables` so abusive traffic drops before reaching user space.

## 2. Behavior & Rules

- **Own IPs / Allowlist (`gateway/feature/allowlist`):**
  - Operator-scoped entries (Caddyfile, block `allowlist`; CLI `schild allow`, dashboard): IPs, CIDRs, or DynDNS hostnames with TTL (`24h`, `7d`, `30d`, `never`), level `no_block` (inspects/logs, never blocks) or `bypass_waf` (skips all checks), and optional `quiet` (only with `bypass_waf`, default `false`: skips normal request events, hourly event summaries, and `monitoring` — whether passed or answered by a website lock or maintenance page — so health-check and monitoring pings do not enter dashboard **Ereignisse**, **Anfragen**, Integration API `/requests`, traffic summaries, or exports, while keeping hard-limit refusals, incidents, and audit entries; [`RFC-0187`](../rfcs/0187-allowlist-quiet-bypass.md)). Stored operator entries can be edited in place via `PATCH /api/v0/allowlist/{id}` (target, label, level, `quiet`, and TTL while preserving `id`, `created_at`, and `source`), audited as `allowlist.update` and replicated to cluster peers; configuration entries (`cfg-*` / `source == "config"`) remain read-only (`409 Conflict`). Operator own IPs always win over every block, including cluster-replicated blocks.
  - Website-scoped entries (`website_allowlist_v1`, via Integration API, max 50/website, capped at `no_block`): beat website manual blocks and automatic scenarios/rate limits, but do **not** bypass operator/agent manual blocks ([`FEAT-04`](websites-and-scope.md)).
- **Manual & Agent blocks:**
  - Dashboard manual blocks (source `dashboard`) and Agent API blocks (source `agent:<token id>`, scope `blocks:write`, budgets `block_writes_per_hour_per_token` = 600, `max_agent_blocks` = 2,000) share the same active block table and incident model (`XXXX-XXXX`), capped at 24 h (7 days for hosting IPs).
  - Never block allowlisted IPs; lifting/releasing in the dashboard lifts all blocks for that address across the cluster (`ClassLifts`).
- **Released clients (`gateway/feature/released_clients/`):** Releasing an incident in the dashboard stores an exception for the client (IPv4 address or IPv6 `/64`), the sources that blocked it and an end. Until then these sources do not block the client. A group shares the exceptions.
- **Website-scoped manual blocks (`gateway/feature/blocked_addresses/`):** Set via Integration API (`blocks:write`, max 50/website); scoped strictly to one website and never pushed to the host firewall. The hot path asks for them before the blocks for the whole gateway, and either one stops the request. It does not ask for an own IP. A blocked client gets the `403` page without an incident number.
- **Host nftables firewall (`schild firewall run`, `gateway/internal/host/nftfw`):**
  - Runs as a separate process/container with only `CAP_NET_ADMIN` (the gateway itself holds no firewall capability).
  - Long-polls `POST /agent/v0/firewall/sync` (scope `firewall:sync`, `$SCHILD_FIREWALL_TOKEN`) and maintains nftables table `inet schild` directly over netlink (no `nft` binary needed) with per-element kernel timeouts, dropping TCP/UDP to ports **80 and 443** on `prerouting` (priority `-150`). Removes the table cleanly on `SIGTERM` or `schild firewall off`.
  - Allowlist overlap check (`AllowlistState.Overlaps`) ensures an allowlisted IP inside a blocked IPv6 `/64` keeps that `/64` out of nftables.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { allowlist { … } }`):** `entries`, at most 1,024, each with one of `ip`, `cidr`, `host`, and with `label`, `level`, optional `quiet` (`on`/`off`, `bypass_waf` only) and `expires`. Wrong entries are refused at start and reload.
- **CLI:** `schild allow IP|CIDR|HOST|--mine [--ttl ..] [--level ..] [--quiet]`, `schild allow list|rm ID`, `schild firewall run|status|off`.
- **APIs:** Dashboard `/api/v0/allowlist*` (including `PATCH /api/v0/allowlist/{id}` for editing stored entries), `/api/v0/blocks*`; Agent `POST /agent/v0/blocks`, `POST /agent/v0/incidents/{incident}/lift`, `POST /agent/v0/firewall/sync`; Integration `/integration/v0/allowlist*`, `/integration/v0/blocks*`.
- **Contracts:** [`contracts/agent-block.schema.json`](../../contracts/agent-block.schema.json), `contract/firewall/`, `contract/agentapi/`.

## 4. Invariants & Acceptance Criteria

- **AC-1:** An operator own IP (config, CLI, or dashboard) is never blocked at the gate or pushed into nftables, including when it overlaps a blocked IPv6 `/64`.
- **AC-2:** `schild run` requires zero `CAP_NET_ADMIN` privileges; nftables writes happen exclusively in `schild firewall run`.
- **AC-3:** A block created or lifted on the gateway propagates into `inet schild` within ~1 second and is cleaned up automatically by kernel timeout or `SIGTERM`.

## 5. Known Gaps & Non-Goals

- Host-wide banning for non-web ports (SSH, mail, all ports), SSH log parsing, portscan/NFLOG detection, and Spamhaus DROP lists are not built (`schild firewall run` enforces ports 80/443 only).

## 6. Code & Verification Map

- **Implementation:** `gateway/feature/allowlist/{config,internal}/` (settings and service of the Caddy module `schild.allowlist`; a build without it knows no own address), `gateway/feature/allowlist/allowlist.go` (what others ask it), `gateway/feature/blocked_addresses/` (the blocks for one website, the Caddy module `schild.blocked_addresses` with a stage of the hot path of its own; a build without it blocks no address for a website and has no `/integration/v0/blocks`), `gateway/feature/behaviour/internal/behaviour_engine/agentblocks.go` and `gateway/feature/behaviour/internal/{client_blocks,release_incident,kept_blocks,group_blocks}.go`, `gateway/feature/behaviour/internal/{behaviour_tables,stored_blocks}/` (the blocks for the whole gateway, of the module `schild.behaviour`; the last two are what `schild.db` keeps of them), `gateway/internal/host/nftfw/`, `gateway/feature/allowlist/internal/command_allow.go`, `gateway/feature/behaviour/internal/command_firewall.go`, `gateway/feature/released_clients/` (the Caddy module `schild.released_clients`; a build without it releases no client)
- **Contracts:** `contract/firewall/`, `contract/agentapi/blocks.go`, `contracts/vectors/agent-block/`
- **Tests:** `gateway/feature/allowlist/{config,internal,caddymodule}/*_test.go`, `gateway/feature/blocked_addresses/internal/*_test.go`, `gateway/internal/core/{allow_reload,behaviour_module}_test.go`, `gateway/internal/host/nftfw/*_test.go`, `gateway/feature/hot_path/internal/request_path/humancheck_test.go`
- **Related ADRs:** [`ADR-0007`](../adr/0007-separate-listeners-and-auth-models.md), [`ADR-0010`](../adr/0010-storeless-p2p-cluster.md)

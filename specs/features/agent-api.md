---
id: FEAT-13
title: Gateway Agent API
domain: platform
status: live
updated: 2026-12-31
summary: Exposes a self-describing OpenAPI 3.1 loopback API (/agent/v0) with single-scope bearer tokens so coding agents and automation can inspect traffic, test sample requests, and manage scoped rules, blocks, crawlers, and portal keys.
---

# FEAT-13: Gateway Agent API

## 1. Purpose & Scope

Allows developer coding agents and host automation tools to work with the gateway safely over plain HTTP + `curl` using its bundled OpenAPI specification (`GET /agent/v0/openapi.json`), without needing MCP servers or full admin credentials.

## 2. Behavior & Rules

- **Listener & switch:** Enabled by default (`enabled: true`) on `127.0.0.1:8789` (container wildcard allowed when published on host loopback; outside containers `0.0.0.0` requires `SCHILD_AGENT_API_ANY_INTERFACE=1`). Without a valid bearer token every call answers `401`. Dashboard can toggle the listener live unless the settings have `enabled: false`. A build without the module has no agent API.
- **Host-only single-scope bearer tokens (`sat1_`, SHA-256 stored, TTL 1–365 d, default 90 d):**
  - `agent:read` (default): all `GET` reads — including `GET /agent/v0/events/stream` (live SSE stream with server-side filters `site`, `type`, `outcome`, `net_class`, `min_score`, bounded `Last-Event-ID` replay up to 1,000 events, max 16 concurrent subscribers, non-blocking/fail-open, auto-closes on token expiry or revocation), `GET /agent/v0/events` (with optional `min_score` and `net_class` filters), `GET /agent/v0/blocks` (running pseudonymised blocks filterable by `source` and `net_class` plus caller budget status) — and `POST /agent/v0/rules/test` (dry-run sample request against live rules with zero forwarding/counting/storage).
  - `exceptions:write`: + `createAgentException`, `removeAgentException` (content-addressed 64-hex IDs, narrow path+target+repository).
  - `blocks:write`: + `createAgentBlock` (returns `X-Block-Budget-Limit`, `X-Block-Budget-Remaining`, `X-Block-Cap-Limit`, `X-Block-Cap-Running` headers), `liftAgentBlock` (budgets: `block_writes_per_hour_per_token` = 600, `max_agent_blocks` = 2,000).
  - `fleet:blocks`: + cross-gateway IP blocks issued by the operator's `schild-lab` Fleet Zone (`target.address` + optional `origin_gateway`/`group_id` loop-prevention metadata, [`RFC-0146`](../rfcs/0146-internal-lab-fleet-server.md)). Local allowlists and guardrails (no private/CGNAT/mobile/Tor blocks) always apply.
  - `rules:write`: + switch/sync/reset rule repositories & disable single rules.
  - `crawlers:write`: + `setAgentCrawlers`.
  - `portal:write`: + manage Integration API portal key per-website capabilities and `data_from`.
  - `firewall:sync`: dedicated to `schild firewall run` long-poll only.
  - `export:read`: dedicated to `GET /agent/v0/monitoring/buckets` only.
- **Data & safety:** Events, incidents, and requests include full stored client IPs alongside pseudonyms and `/24`/`/48` (filterable by `?ip=`); visitor text is marked `x-untrusted: true`. Rate limits: `requests_per_minute_per_token` (default 120) and `max_concurrent_per_token` (default 2).
- **Bounded call log:** `schild token log` keeps up to 50,000 rows within `keep_log` (default `30d`), coalesces `429` refusals per token/minute, and evicts before events if `schild.db` hits `storage.max_size`.

## 3. Interfaces & Configuration

- **Config (Caddyfile, `schild { agent_api [<listen>|off] { … } }`):** `requests_per_minute_per_token`, `max_concurrent_per_token`, `keep_log`, `block_writes_per_hour_per_token`, `max_agent_blocks`. A config whose listen address is the address of a website or of another listener of schild is refused, at a start and at a reload (`ADR-0007`).
- **CLI:** `schild token add --scope SCOPE --expires 90d [--label TEXT]`, `schild token list`, `schild token revoke ID`, `schild token log [ID] [-n 50]`.
- **API & Contract:** [`contracts/api/gateway-agent.openapi.yaml`](../../contracts/api/gateway-agent.openapi.yaml) (bundled at `contract/agentapi/openapi.json`).

## 4. Invariants & Acceptance Criteria

- **AC-1:** Every token holds exactly one immutable scope; calling a write endpoint without its matching scope returns `403 scope_required`.
- **AC-2:** `POST /agent/v0/rules/test` never forwards to the upstream, never increments traffic counters, and never writes an event or block.
- **AC-3:** Every write operation records an audit log entry (`actor: agent`) and takes effect before returning HTTP 2xx.
- **AC-4:** `GET /agent/v0/events/stream` is non-blocking and fail-open, enforces a hard cap of 16 concurrent subscribers (`429` when full) and bounded `Last-Event-ID` replay (max 1,000 sequence numbers), and closes open streams when the calling token expires or is revoked.
- **AC-5:** `GET /agent/v0/blocks` returns running pseudonymised blocks alongside the token's live budget counts, and `POST /agent/v0/blocks` reports matching `X-Block-Budget-*` and `X-Block-Cap-*` headers.

## 5. Known Gaps & Non-Goals

- Human-check and access-lock writes are not exposed on `/agent/v0` yet.
- MCP protocol support was intentionally removed in favor of plain HTTP + OpenAPI (`GET /agent/v0/openapi.json`).

## 6. Code & Verification Map

- **Implementation:** the module `schild.agent_api`: `gateway/feature/agent_api/` (endpoints of other modules in `endpoint.go`, code in `internal/`, registration in `caddymodule/`), `gateway/feature/agent_api/internal/agent_status.go` (the config version it names: a hash of the settings of the gateway and its modules and of `rules.d`, as loaded; comments and the websites are not in it), `gateway/feature/agent_api/internal/command_token.go`, `gateway/feature/{crawlers,integration_api}/internal/for_agent_api.go` (the endpoints for crawlers and portal keys)
- **Contracts:** `contract/agentapi/`, `contracts/api/gateway-agent.openapi.yaml`
- **Tests:** `gateway/feature/agent_api/internal/*_test.go`, `gateway/feature/agent_api/test/agent_api_module_test.go`, `gateway/feature/agent_api/test/agentswitch_test.go`, `contract/agentapi/*_test.go`
- **Related ADRs:** [`ADR-0006`](../adr/0006-content-addressed-rule-exceptions.md), [`ADR-0007`](../adr/0007-separate-listeners-and-auth-models.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md), [`ADR-0013`](../adr/0013-two-zone-lab-and-fleet-server.md)

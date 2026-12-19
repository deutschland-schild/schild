---
title: Schild Product & Engineering Roadmap
updated: 2026-12-19
summary: High-level target ("Soll") feature overview across Now (Gateway Beta), Next (Internal Lab & Fleet v1), and Later (Federated Network v2), linking planned capabilities to RFCs, PRs, and Living Feature Specs.
---

# Schild Product & Engineering Roadmap

This page is the single high-level **"Soll" (target state)** overview for Schild.

- **Shipped reality ("Ist")** lives in [Feature Specs](features/README.md) (`FEAT-01`–`FEAT-17`) and [Contracts](../contracts/README.md).
- **Detailed ideas & bug triage** live in [GitHub Issues](https://github.com/deutschland-schild/schild/issues).
- **Approved implementation blueprints** live in [RFCs](rfcs/README.md) (`draft → accepted → implemented`).

## How an item moves from idea to shipped

1. **Idea / Need:** Open a GitHub Issue (`Feature / Spec Proposal`).
2. **Prioritized:** Add the item to **Now / Next / Later** on this Roadmap.
3. **Spec-First:** Open an RFC PR (`specs/rfcs/NNNN-*.md`, `draft → accepted`) + optional UX prototype (`/preview/` or `/preview/lab/`).
4. **Shipped:** Implement with `AC-*` tests, update the matching `specs/features/*.md` (`Ist = Soll`), mark the RFC `implemented`, and move the item off the open Roadmap.

## Now — Standalone Gateway Hardening (Alpha → Beta)

Focus: rock-solid single-server and cluster gateway operations, clean internal architecture, and full per-website controls.

| Capability | Status | Tracking | Related Specs / ADRs |
| --- | --- | --- | --- |
| Gateway internal architecture modularization (`internal/app` untangling & hot-path boundaries) | In Progress (PR) | [PR #149](https://github.com/deutschland-schild/schild/pull/149), [PR #155](https://github.com/deutschland-schild/schild/pull/155) | [`ADR-0002`](adr/0002-no-sync-storage-in-hot-path.md), [`FEAT-01`](features/ingress-and-proxy.md) |
| Live SSE event stream, active blocks list & filters on Agent API | In Progress (PR) | [PR #144](https://github.com/deutschland-schild/schild/pull/144) | [`FEAT-13`](features/agent-api.md) |
| OTLP/HTTP & NATS event/request export | In Progress (PR) | [PR #145](https://github.com/deutschland-schild/schild/pull/145) | [`FEAT-11`](features/monitoring-and-request-ring.md) |
| Dynamic UX prototype previews (`/preview/` & `/preview/lab/`) in PR Deploy Previews | Ready for PR | Branch `feat/pr-dashboard-preview` | [`RFC-0001`](rfcs/0001-spec-driven-workflow.md) |
| Complete per-website settings & `behaviour.block_scope` (v2 cluster records) | Planned | Needs RFC | [`FEAT-04`](features/websites-and-scope.md), [`contracts/website-scope.md`](../contracts/website-scope.md) |
| Ordered path-based access rules per website (allow/deny/password with DynDNS/CIDR) | Planned | Needs RFC | [`FEAT-09`](features/access-lock-and-maintenance.md) |
| Independent black-box measurements of Integration API & Audit Log | Planned | `tests/testlab/` | [`FEAT-14`](features/integration-api.md), [`FEAT-16`](features/audit-log-and-server-check.md) |

## Next — Internal Lab & Fleet Server v1 (Agencies & Hosters)

Focus: day-1 operational value for multi-gateway operators with strict two-zone privacy isolation (`fleet.db` private vs. IP-free `store.db`).

| Capability | Status | Tracking | Related Specs / ADRs |
| --- | --- | --- | --- |
| Internal Lab & Fleet Server v1 (`fleet.db`, gateway groups, `fleet:blocks`, SSE event ring, Lab Fleet UI) | RFC Draft + Impl (PR) | [PR #146](https://github.com/deutschland-schild/schild/pull/146) (`RFC-0002`, `ADR-0013`) | [`FEAT-13`](features/agent-api.md), [`FEAT-17`](features/federated-network-prototype.md) |
| Private 1-of-1 Fleet Rule Repository distribution via unified `RuleRepository` consumer | Planned | Follow-up to `RFC-0002` | [`ADR-0004`](adr/0004-unified-rule-repositories.md), [`ADR-0005`](adr/0005-seclang-allowlist-subset.md) |
| System topology & isolation proof (`PROFILE=t2-internal`: 2 headless gateways + 1 internal `schild-lab`) | Planned | Follow-up to `RFC-0002` | [`FEAT-17`](features/federated-network-prototype.md) |
| Pluggable Fleet transport adapters beyond SSH tunnel (WireGuard / NetBird / mTLS mesh) | Planned | Needs RFC + ADR | [`FEAT-13`](features/agent-api.md) |

## Later — Federated Network v2 & Platform Extensions

Focus: multi-operator threat intelligence layered cleanly on top of Lab v1 without compromising privacy or gateway autonomy.

| Capability | Status | Tracking | Related Specs / ADRs |
| --- | --- | --- | --- |
| External Lab-to-Lab federation (`k-of-n >= 2` independent operators, `schild-relay`, C2SP transparency witnesses) | Prototype in Test Lab | Needs v2 RFC | [`ADR-0016`](adr/0016-federated-trust-chain-and-untrusted-relays.md), [`FEAT-17`](features/federated-network-prototype.md) |
| Unlinked signal submission transport (OHTTP / Privacy Pass) | Planned | Needs Tier 3 RFC + ADR | [`ADR-0008`](adr/0008-operator-boundary-data-minimization.md), [`contracts/signal.md`](../contracts/signal.md) |
| Multi-tenant Fleet logins & per-customer roles (OIDC / Passkeys) | Planned | Needs Tier 3 RFC + ADR | [`ADR-0009`](adr/0009-single-tenant-gateway-portal-api.md) |
| Network-layer feed integration (e.g. Spamhaus DROP with 7-day observe grace) & CrowdSec bouncer coexistence | Planned | Needs RFC | [`FEAT-10`](features/allowlist-and-blocks.md) |
| Gateway host-check agent (`schild-agent`) production opt-in | Built (gated off) | Needs release decision | [`FEAT-16`](features/audit-log-and-server-check.md), [`contracts/host-check.md`](../contracts/host-check.md) |

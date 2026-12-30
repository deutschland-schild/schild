---
title: Schild Product & Engineering Roadmap
updated: 2026-12-20
summary: Durable three-milestone strategy for Schild (Gateway Beta, Lab & Fleet v1, Federation v2 & Post-Quantum) backed by live GitHub Milestones for release planning.
---

# Schild Product & Engineering Roadmap

This page defines the high-level **target strategy** for Schild. Live release tracking, open PRs, and issue triage live on GitHub so this page never drifts or causes merge conflicts:

- **Release planning & live progress:** [GitHub Milestones](https://github.com/deutschland-schild/schild/milestones)
- **Shipped reality on `main`:** [Feature Specs](features/README.md) (`FEAT-01`–`FEAT-17`) and [Contracts](../contracts/README.md)
- **Approved implementation blueprints:** [RFCs](rfcs/README.md) (`draft → accepted → implemented`)

## How work moves from idea to release

1. **Idea / Need:** Open a [GitHub Issue](https://github.com/deutschland-schild/schild/issues) and assign it to a Milestone.
2. **Spec-First (Tier 2/3):** Open an RFC PR (`specs/rfcs/NNNN-*.md`, `draft → accepted`) — for UI work, include mock-mode views in `dashboard/` for interactive preview.
3. **Shipped:** Implement with `AC-*` tests, update the matching `specs/features/*.md`, mark the RFC `implemented`, and close the issue/PR inside its GitHub Milestone.

## 1. Gateway Beta (Alpha → Beta)

**Live tracking:** [Milestone #1 — Gateway Beta](https://github.com/deutschland-schild/schild/milestone/1)

Focus: production-ready standalone and clustered `schild` gateway operations, modern observability/SIEM integration, Kubernetes compatibility, and clean internal architecture.

- **Live SSE, Sentinel & Automation:** Real-time SSE event streaming, active blocks visibility, filters, and token budgets on the Agent API ([`FEAT-13`](features/agent-api.md)) for 24/7 Sentinel agents and external consumers.
- **Logging, Telemetry & SIEM Export:** Non-blocking **OTLP/HTTP** (VictoriaLogs, Grafana Loki, OTel Collector, Elastic/SIEM) and **NATS** (Core & JetStream) event/request export ([`FEAT-11`](features/monitoring-and-request-ring.md)).
- **Kubernetes & Existing Ingress Compatibility:** Forward mode to run Schild as a sidecar/outbound hop behind Traefik or Kubernetes Ingress (`HTTP_PROXY`), plus ephemeral-pod cluster identity ([`FEAT-01`](features/ingress-and-proxy.md), [`FEAT-15`](features/cluster.md)).
- **Gateway Architecture & Test Speed:** Incremental modularization of `gateway/internal/core` ([`ADR-0002`](adr/0002-no-sync-storage-in-hot-path.md)) and fast, load-independent tests.
- **Cluster Hardening, Scale & Rules:** Compact monitoring ring for up to 500 websites, complete per-website settings and ordered path rules ([`FEAT-04`](features/websites-and-scope.md), [`FEAT-09`](features/access-lock-and-maintenance.md)), cluster lock/DNS-challenge hardening ([`FEAT-15`](features/cluster.md)), richer exception conditions ([`FEAT-05`](features/waf-and-rules.md)), and CMS rule packs (e.g. Neos).

## 2. Lab & Fleet v1 (Agencies & Hosters)

**Live tracking:** [Milestone #2 — Lab & Fleet v1](https://github.com/deutschland-schild/schild/milestone/2)

Focus: day-1 operational value for multi-gateway operators with strict two-zone privacy isolation (`fleet.db` private vs. IP-free `store.db`).

- **Internal Lab & Fleet Server v1:** Central multi-gateway management, fleet-wide block propagation (`fleet:blocks`), live SSE event ring, and Lab Fleet UI ([`FEAT-13`](features/agent-api.md), [`FEAT-17`](features/federated-network-prototype.md)).
- **Private Fleet Rule Distribution:** 1-of-1 fleet rule repositories via the unified `RuleRepository` consumer ([`ADR-0004`](adr/0004-unified-rule-repositories.md), [`ADR-0005`](adr/0005-seclang-allowlist-subset.md)).
- **Multi-Tenancy & Transports:** Tenant isolation for agencies and hosters ([`ADR-0009`](adr/0009-single-tenant-gateway-portal-api.md)), `t2-internal` topology proof, and pluggable fleet transports beyond SSH tunnels (WireGuard / NetBird / mTLS mesh).

## 3. Federation v2 & Post-Quantum

**Live tracking:** [Milestone #3 — Federation v2 & Post-Quantum](https://github.com/deutschland-schild/schild/milestone/3)

Focus: multi-operator threat intelligence and long-term cryptographic resilience without sacrificing gateway autonomy or privacy.

- **External Lab-to-Lab Federation:** Independent `k-of-n >= 2` operator trust chain, untrusted relays ([`ADR-0016`](adr/0016-federated-trust-chain-and-untrusted-relays.md), [`FEAT-17`](features/federated-network-prototype.md)), and unlinked signal transport (OHTTP / Privacy Pass, [`ADR-0008`](adr/0008-operator-boundary-data-minimization.md)).
- **Post-Quantum Cryptography:** Post-quantum signatures for cluster records and apt repository keys, plus dashboard visibility for post-quantum TLS key-exchange traffic.
- **Platform Extensions:** Network-layer feeds (e.g. Spamhaus DROP with observe grace), CrowdSec bouncer coexistence ([`FEAT-10`](features/allowlist-and-blocks.md)), and production opt-in for `schild-agent` host checks ([`FEAT-16`](features/audit-log-and-server-check.md)).

---
id: FEAT-17
title: Federated Lab & Relay Network (Test-Lab Prototype)
domain: platform
status: prototype
updated: 2026-12-19
summary: Implements the prototype Lab Core (schild-lab), internal v1 Fleet Zone (fleet.db, gateway groups, live SSE events, Fleet UI), and Relay SSE stream (schild-relay) with DSSE/Ed25519 envelopes, k-of-n co-signing, and RFC 6962 log roots.
---

# FEAT-17: Federated Lab & Relay Network (Test-Lab Prototype)

## 1. Purpose & Scope

> **Prototype only — not part of the released `schild` gateway.** The standalone gateway sends no signals and consumes no remote bundles or relays. `lab/` and `relay/` run exclusively in the local Docker test lab (`tests/testlab/`) to validate cryptographic protocols, scoring, co-signing, and adversary resistance (`tests/adversaries/`).

## 2. Behavior & Rules

- **Cryptographic envelopes (`contracts/envelope.md`, `contract/dsse`, `contract/verify`):** DSSE v1 with Ed25519, canonical base64, strict JSON, domain-separated `payloadType` (`application/vnd.schild.<kind>.v0+json`), and key purposes (`signal`, `feedback`, `ack`, `rules`, `checkpoint`).
- **IP-free signals (`contracts/signal.md`, `schild.signal/0.3`):** Positive field list + recursive forbidden-key check + `noLeak` regexes; 5-minute floored `time_bucket`; canonical `request_sig`; lab `POST /v0/submit` answers with signed ack + flow control (`retry_after_ms`, `max_batch`).
- **Lab Core (`lab/`, `schild-lab`) & Lab Dashboard (`dashboard/apps/lab-dashboard`):** Durable segment queue, pattern scoring, rule candidates validated by `contract/seclang`, peer co-signing (`contracts/cosign.md`), RFC 6962 transparency log root (`contract/logtree`), and human approval / emergency withdrawal UI (`Netzregel-Vorschläge`).
- **Internal Fleet Zone v1 (`lab/internal/fleet/`, `lab/internal/dashboard/fleet.go`, [`RFC-0002`](../rfcs/0002-internal-lab-fleet-server.md)):** Pure-Go SQLite `fleet.db` strictly isolated from `store.db`/`queue/`; manages attached headless gateways over the Gateway Agent API (`127.0.0.1:8789`, `fleet:blocks`), gateway groups (`off` | `suggest` | `auto` block propagation with loop/allowlist/CGNAT guardrails), live SSE fleet event ring + website monitoring metrics (`/api/v0/fleet/*`), and the `"Eigene Gateways"` view under `"Eigenes Netz · privat"` in `lab-dashboard`.
- **k-of-n rule bundles & Relay SSE stream (`relay/`, `schild-relay`, `contracts/stream.md`):** Full-state bundles (≤500 rules, ≤1 MiB, monotonic `version`, rollback & equivocation checks, valid signatures from ≥k distinct operators with floor `k >= 2`, default `3`), signed withdrawals (`seq`, emergency stop), 60 s freshness checkpoints, and SSE stream resumption (`<epoch>-<seq>`, 15 s heartbeat).
- **Adversary suite (`tests/adversaries/`):** Tests malicious labs, Sybil clients, poisoned rules, SecLang differential fuzzing, and egress leak checks (`T19`).

## 3. Interfaces & Configuration

- **Config:** [`contracts/config/lab.schema.json`](../../contracts/config/lab.schema.json) (`lab.yaml`).
- **APIs & Contracts:** [`contracts/api/lab-dashboard.openapi.yaml`](../../contracts/api/lab-dashboard.openapi.yaml), [`contracts/envelope.md`](../../contracts/envelope.md), [`contracts/signal.md`](../../contracts/signal.md), [`contracts/stream.md`](../../contracts/stream.md), [`contracts/cosign.md`](../../contracts/cosign.md), [`contracts/auth.md`](../../contracts/auth.md).

## 4. Invariants & Acceptance Criteria

- **AC-1:** `make contracts-test` validates all signal, feedback, ack, submission, bundle, withdrawal, checkpoint, stream, peer-request, and log-tree golden vectors identically in Go and Python.
- **AC-2:** `make adversaries-test` passes all malicious-lab, Sybil, poisoned-rule, and SecLang-fuzz checks.
- **AC-3:** Released `schild` gateway binaries never send signals or connect to labs/relays.

## 5. Known Gaps & Non-Goals

- Production Lab deployment, `PROFILE=t2-internal` system measurement, 1-of-1 Fleet rule-repository distribution, OHTTP/Privacy Pass tokens, and C2SP transparency-log witnesses remain open work items tracked under [`RFC-0146`](../rfcs/0146-internal-lab-fleet-server.md) and future RFCs.

## 6. Code & Verification Map

- **Implementation:** `lab/`, `relay/`, `dashboard/apps/lab-dashboard/`, `tests/testlab/`, `tests/adversaries/`
- **Contracts:** `contract/{dsse,msg,verify,transport,auth,stream,peerauth,logtree}/`
- **Tests:** `make test`, `make adversaries-test`, `make testlab-up PROFILE=t1 && make smoke PROFILE=t1`
- **Related ADRs & RFCs:** [`ADR-0001`](../adr/0001-contracts-first-dual-crosscheck.md), [`ADR-0005`](../adr/0005-seclang-allowlist-subset.md), [`ADR-0008`](../adr/0008-operator-boundary-data-minimization.md), [`ADR-0013`](../adr/0013-two-zone-lab-and-fleet-server.md), [`ADR-0016`](../adr/0016-federated-trust-chain-and-untrusted-relays.md), [`RFC-0146`](../rfcs/0146-internal-lab-fleet-server.md)

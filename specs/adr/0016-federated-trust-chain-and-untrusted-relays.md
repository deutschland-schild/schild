---
id: ADR-0016
title: Federated Cryptographic Trust Chain (DSSE/Ed25519, k-of-n Co-Signing, Untrusted Relays)
scope: lab
status: accepted
date: 2026-10-26
supersedes: ""
summary: Secures federated rule distribution with DSSE v1 Ed25519 envelopes, k-of-n distinct-operator co-signing (floor 2), untrusted SSE relays, freshness checkpoints, and RFC 6962 log roots.
---

# ADR-0016: Federated Cryptographic Trust Chain (DSSE/Ed25519, `k-of-n` Co-Signing, Untrusted Relays)

## Context

In Schild's federated network design (`lab/` and `relay/`), a compromised single Lab operator or a hostile Relay server must never be able to push malicious WAF rules, silently replay old rule bundles, freeze updates undetected, or forge emergency withdrawals across participating gateways.

## Decision

1. **DSSE v1 + Ed25519 envelopes (`contracts/envelope.md`):** Every signed network message (signals, feedback, acks, rule bundles, withdrawals, checkpoints, peer requests) uses a strict canonical DSSE v1 envelope with domain-separated `payloadType` (`application/vnd.schild.<kind>.v0+json`) and purpose-bound Ed25519 keys (`signal`, `feedback`, `ack`, `rules`, `checkpoint`).
2. **`k-of-n` independent operators (floor `k >= 2`, default `3`):** A federated rule bundle is accepted only when validly signed by at least `k` **distinct operators** configured in the client's local trust roots. Multiple Labs run by the same operator count once (Sybil protection).
3. **Untrusted Relays (`contracts/stream.md`):** `schild-relay` is a pure fan-out SSE forwarder. It can delay or drop events, never forge them. Gateways verify every signature, monotonic bundle `version`, rollback protection, equivocation checks, and 60 s signed freshness checkpoints locally.
4. **Transparency & co-signing (`contracts/cosign.md`):** Labs co-sign proposals over peer-authenticated requests and publish RFC 6962 Merkle tree log roots (`contract/logtree`) so any split-view or silent rule injection is publicly auditable.
5. **Local trust roots only:** Trust keys and operator thresholds are configured locally on each gateway and can never be modified remotely via a fleet server or relay.

## Consequences

- **Positive:** Survives compromise of any single Lab operator or any number of Relays; every cryptographic check is dual-verified in Go and Python ([ADR-0001](0001-contracts-first-dual-crosscheck.md)) and attacked continuously by `tests/adversaries/`.
- **Trade-offs:** Higher operational coordination for federated releases — which is why standalone gateways ship without federated features ([ADR-0004](0004-unified-rule-repositories.md)) until the Lab network matures.
- **Enforcement:** Verified by `mise run //contract:test:vectors` (`contract/dsse`, `contract/verify`, `contract/logtree`) and `mise run //tests/adversaries:test`.

## Alternatives Considered

- **Single central signing authority (TLS-only trust):** Creates a single point of compromise and governance capture incompatible with Schild's non-partisan, multi-operator mission.
- **Trusted relays holding signing keys:** Expands the blast radius of every public edge relay into a full rule-signing compromise.

## Related

- Feature Spec: [`FEAT-17`](../features/federated-network-prototype.md)
- Contracts: [`contracts/envelope.md`](../../contracts/envelope.md), [`contracts/stream.md`](../../contracts/stream.md), [`contracts/cosign.md`](../../contracts/cosign.md), [`contracts/auth.md`](../../contracts/auth.md)
- Related ADRs: [`ADR-0001`](0001-contracts-first-dual-crosscheck.md), [`ADR-0004`](0004-unified-rule-repositories.md), [`ADR-0005`](0005-seclang-allowlist-subset.md), [`ADR-0008`](0008-operator-boundary-data-minimization.md)

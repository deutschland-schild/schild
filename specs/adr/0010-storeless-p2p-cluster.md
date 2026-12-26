---
id: ADR-0010
title: Storeless peer-to-peer cluster replication via signed records
scope: gateway
status: accepted
date: 2026-11-21
supersedes: ""
summary: Gateways form HA groups of 2–16 nodes directly node-to-node over mutual TLS 1.3 using signed HLC records, requiring no external database, cache, or quorum.
---

# ADR-0010: Storeless peer-to-peer cluster replication via signed records

## Context

Small and medium operators frequently deploy **two** gateways behind a cloud load balancer for high availability. Requiring an external Valkey/Redis cluster, etcd, or a 3-node Raft quorum would double operational complexity and break 2-node deployments whenever one node restarts for maintenance.

## Decision

1. **Zero external store, zero quorum requirement:** Two gateways form a complete cluster (tested up to 16 nodes behind a load balancer). If one node fails or restarts, remaining nodes continue serving traffic uninterrupted with their full local state.
2. **Mutual TLS 1.3 mesh with group secret admission:** Nodes authenticate via Ed25519 node keys over `cluster.listen` (private IP only). A shared `cluster.secret_file` (≥32 bytes, strict file permissions) admits new nodes; explicit removal (`schild cluster remove`) permanently revokes a node even if it still holds the secret.
3. **Signed HLC records (`contracts/cluster.md`, record version `1`):** State replicates as signed, last-write-wins or conflict-free entry records across typed classes: `members`, `incident_blocks`, `lifts`, `settings`, `access`, `logins`, `erasure`, `certificates`, `jobs`, and `routes` (plus mesh sharing of events, incidents, request rings, metrics, and server-check reports). Unknown future classes/versions are stored unread for rolling upgrades.
4. **Zero request-path blocking:** Requests never wait on peer RPCs; behaviour/rate-limit counters gossip asynchronously once per second.

## Consequences

- **Positive:** Trivial 2-node HA setup with a single shared secret file; survives network partitions and single-node failures without losing availability.
- **Trade-offs:** Eventually consistent (~1 s propagation for blocks and counters); clock skew >60 s causes record deferral and self-eviction safeguards, so nodes must run NTP.
- **Enforcement:** `cluster-record` golden vectors (Go + Python), `contract/cluster`, and multi-node convergence/partition tests in `gateway/internal/core` (`cluster_*_test.go`).

## Alternatives Considered

- **External Valkey / Redis control store:** Rejected because operators would have to deploy, secure, back up, and make highly available a second stateful system just to run two gateways.
- **Embedded Raft consensus:** Rejected because Raft requires at least 3 nodes for fault tolerance and stalls writes during single-node maintenance in a 2-node setup.

## Notes

- **2026-12-26:** The gateways of a group may have different modules, during an update and otherwise ([RFC-0153](../rfcs/0153-schild-core-caddy-module.md), section 3). A gateway shares what the modules of its own build share, keeps the records of everything else unread and hands them on. So unknown *things* in the classes `settings`, `access` and `logins` are now kept too, not only unknown classes and versions. A module that comes back takes the group's state from these records before it shares anything. The decision above stands: no store, no quorum, and no gateway refuses to start or to talk because of the modules of another one.
- **2026-12-26:** Deleted accounts and agent tokens stay deleted. "The later change wins" brought an account back when a gateway that was cut off changed it after another one had deleted it. Now a row that was created before its deletion stays deleted. The winner of two records is still the one with the later clock, on every gateway; a gateway that finds the wrong one winning writes the other again (`contracts/cluster.md` section 3). A changed rule for the winner was rejected: gateways of two releases would hold different records during an update, and never settle. So was a new field in the records, because earlier releases refuse data with a field they do not know. The two times the rule needs were in the records already. The rule names `users` and `agent_tokens` in the contract, not in the declaration of a shared table: a gateway without the module `dashboard` has to apply it too, and it knows only the records.

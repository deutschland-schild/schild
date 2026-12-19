---
id: ADR-0006
title: Content-addressed rule exceptions with node-local rule numbers
scope: gateway
status: accepted
date: 2026-12-14
supersedes: ""
summary: Rule exceptions are identified globally by the 64-hex SHA-256 hash of (website, path, target, repository) with per-rule grants, while SecRule numbers stay node-local.
---

# ADR-0006: Content-addressed rule exceptions with node-local rule numbers

## Context

Earlier alpha releases identified rule exceptions by a sequential Coraza SecRule ID (`1900000..1999999`). In a multi-node cluster, two gateways creating exceptions simultaneously allocated the same numeric ID for different exceptions, causing silent overwrites during mesh sync; creating two exceptions for the same `(website, path, target)` produced duplicate IDs; and removing one rule from a shared exception caused race conflicts.

## Decision

1. **Canonical content-addressed ID (`contract/agentapi/exceptions.go`):** Every rule exception's public `id` across all three APIs (Dashboard, Agent, Integration) is the 64-character lowercase hex SHA-256 of `(website, path, target, repository)`.
2. **Per-rule grants (`rule_exceptions_v3`):** Each excepted rule ID inside an exception is stored and replicated as an independent grant (`key = [<exception_id>, <rule_id>]`) carrying reason, author, and timestamp. Adding rules on two gateways simultaneously merges additively with zero conflicts; removing one rule removes only its grant.
3. **Node-local SecRule numbering (`rule_exception_numbers_v1`):** Each gateway maps exception IDs to local SecRule numbers (`1900000..1999999`) for Coraza compilation. `rule_number` is exposed read-only for local diagnostics and never used as an API or cluster key.
4. **Narrow scope enforced:** Exceptions always bind to an explicit website, path, target parameter/header, and repository, with caps of 256 exceptions (4,096 total excepted rules) per gateway (50 per website via Integration API).

## Consequences

- **Positive:** Conflict-free concurrent exception creation across cluster nodes, idempotent API calls, and clean attribution when operator and portal both except rules on the same field.
- **Trade-offs:** Breaking wire change from `0.1.0-alpha.15` numeric exception IDs; API clients must treat `id` as an opaque 64-hex string.
- **Enforcement:** `rule-exception` golden vectors (Go + Python), `contract/agentapi`, cluster convergence tests (`TestTheSameExceptionOnTwoGatewaysIsOne`, `TestRulesSetForOneValueAtTheSameMomentAddUp`).

## Alternatives Considered

- **Random UUIDs per exception:** Rejected because two gateways creating an exception for the same `(website, path, target)` simultaneously would still create two divergent records instead of converging on one.
- **Centralized ID allocator:** Rejected because clusters are storeless P2P with no leader or quorum (ADR-0010).

---
id: SPEC-NNNN
title: Short descriptive title
status: draft
tier: 2
area: gateway
issue: ""
pr: ""
updated: YYYY-MM-DD
summary: One-sentence summary shown on the /specs index page.
---

# SPEC-NNNN: Short descriptive title

## 1. Problem & Goal

Describe the concrete user or operator problem this change solves and why now (3–5 sentences). Link relevant user stories (`US-*`) or issues if applicable.

## 2. Scope & Non-Goals

- **In scope:** ...
- **Explicitly out of scope:** ...

## 3. Behavior & Interfaces

Describe the externally observable behavior. Link concrete files rather than duplicating schemas:

- **Contracts / Schemas / OpenAPI:** `contracts/...`
- **CLI / Config:** `schild ...`, `schild.yaml` keys
- **UI / Dashboard:** affected views and states (optional link to prototype or screenshot)

## 4. Acceptance Criteria

Each criterion must be observable and map 1:1 to at least one automated test (`Test..._AC1_...`).

- **AC-1:** Given ..., when ..., then ...
- **AC-2:** Given ..., when ..., then ...
- **AC-3 (Error / boundary case):** Given ..., when ..., then ...

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** Does any data cross the operator boundary? Are visitor IPs kept local?
- **Hot-path impact:** Does this run per HTTP request? Confirm zero synchronous SQLite writes and bounded memory/CPU.
- **Failure mode & rollback:** What happens on invalid input, timeout, or partial failure? How can an operator roll back?
- **Threat model (required for Tier 3):** Attacker goals, abuse cases, and mitigations.

## 6. Verification & Documentation

- **Test levels:**
  - [ ] Contract golden vectors (`make contracts-test`)
  - [ ] Go unit + race tests (`make test`, `make gateway-race`)
  - [ ] Dashboard checks / Playwright E2E (`cd dashboard && pnpm check`)
  - [ ] System / load test (`tests/testlab/`)
- **User documentation to update in the implementation PR:** `docs/gateway/...`
- **ADRs created or affected:** `docs/adr/...` (or `none`)

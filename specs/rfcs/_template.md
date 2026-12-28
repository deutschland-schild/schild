---
id: RFC-NNNN
title: Short descriptive proposal title
status: draft
tier: 2
area: gateway
issue: ""
pr: ""
updated: YYYY-MM-DD
summary: One-sentence summary of the proposed change.
---

# RFC-NNNN: Short descriptive proposal title

## 1. Problem & Goal

Start with a small example, usually a Caddyfile, and what goes wrong with it. Describe the concrete user or operator problem this change solves and why now (3–5 sentences). Link relevant issues or user stories (`US-*`).

## In the code

Where everything lies, the folder tree first ([how to write one](README.md#how-to-write-one)):

```text
gateway/feature/<name>/
  <name>.go      the public API
  caddymodule/
  internal/      ...
```

- **Who calls whom:** a small diagram or a list.
- **APIs:** each as a short sketch in code, with why it is needed and whether it exists or is new.
- **What gets public:** each new name, who uses it, and what is missing without it.
- **Outside of the module:** each part, and why it cannot lie inside.
- **Alternatives and costs:** which existing module could do it, and where the design deviates from the rest of the repository.

## 2. Scope & Non-Goals

- **In scope:** ...
- **Explicitly out of scope:** ...

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/...`
- **Contracts / Schemas / OpenAPI:** `contracts/...`
- **CLI / Config / UI:** ...

## 4. Acceptance Criteria

Each criterion maps 1:1 to at least one automated test in the implementation PR.

- **AC-1:** Given ..., when ..., then ...
- **AC-2:** Given ..., when ..., then ...
- **AC-3 (Error / boundary case):** Given ..., when ..., then ...

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** ...
- **Hot-path impact:** Confirm zero synchronous SQLite writes and bounded memory/CPU.
- **Failure mode & rollback:** ...
- **Threat model (required for Tier 3):** ...

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`mise run //contract:test:vectors`)
  - [ ] Go unit + race tests (`mise run test`, `mise run //gateway:test:race`)
  - [ ] Dashboard checks / Playwright E2E (`cd dashboard && pnpm check`)
  - [ ] System / load test (`tests/testlab/`)
- **Living Feature Spec(s) to update:** `specs/features/...`
- **German user docs to update:** `docs/gateway/...`
- **ADRs created or superseded:** `specs/adr/...` (or `none`)

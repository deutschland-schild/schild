---
id: ADR-0009
title: Single-tenant gateway with portal integration API (no customer logins)
scope: gateway
status: accepted
date: 2026-11-25
supersedes: ""
summary: Schild gateways remain single-tenant for the operator; hosters and agencies expose per-website visibility and controls to their customers inside their own portals via the Integration API.
---

# ADR-0009: Single-tenant gateway with portal integration API (no customer logins)

## Context

Hosters and agencies protect hundreds of customer websites on shared gateways and want customers to inspect blocked requests or add narrow rule exceptions. Building full multi-tenant customer accounts, RBAC, SSO, password resets, and billing-driven tenant lifecycles directly inside `schild` would dramatically increase complexity and security attack surface inside a firewall binary.

## Decision

1. **Single-tenant dashboard:** The embedded gateway dashboard has one operator role (`admin`) and no customer accounts or per-website login permissions.
2. **Headless Integration API (`/integration/v0`):** Hosters and agencies integrate Schild into their existing customer portal backend using host-created portal keys (`spk1_`) that mint short-lived, single-website sessions (`sst1_`, default 15 min, max 60 min) carrying explicit capabilities (`traffic:read`, `events:read`, `exceptions:write`, `allowlist:write`, `blocks:write`, `blocks:release`, `access:write`, `addresses:full`) and a portal-provided `actor` ID.
3. **Strict per-website isolation:** Every Integration API endpoint derives the website exclusively from the session token, enforces strict cross-website `404 not_found` indistinguishability, applies per-website write budgets (60/h), marks all visitor/customer text `x-untrusted: true`, and supports `data_from` ownership cutoffs when domains change hands.

## Consequences

- **Positive:** Keeps the firewall binary small and auditable while letting hosters use their existing authentication, branding, and customer support workflows.
- **Trade-offs:** Agencies without their own portal cannot hand customers direct logins to the gateway dashboard.
- **Enforcement:** `contracts/api/integration.openapi.yaml`, `contract/integration`, and cross-website isolation tests in `gateway/internal/core`.

## Alternatives Considered

- **Multi-tenant RBAC inside the gateway dashboard:** Rejected because maintaining customer identity management, SSO, and tenant isolation inside an edge security proxy duplicates every hoster's existing portal and widens the attack surface.

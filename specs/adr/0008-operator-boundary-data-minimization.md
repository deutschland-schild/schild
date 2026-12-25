---
id: ADR-0008
title: Data minimization at the operator trust boundary
scope: cross-cutting
status: accepted
date: 2026-11-20
supersedes: ""
summary: Inside the operator's own trust boundary, full visitor IPs are permitted locally with bounded retention; anything leaving the operator boundary carries only keyed pseudonyms and coarse network classes.
---

# ADR-0008: Data minimization at the operator trust boundary

## Context

Website operators need full visitor IP addresses locally to debug false positives, investigate incidents, and answer GDPR Art. 15/17 requests. Conversely, any federated signal shared outside the operator's own infrastructure must never allow re-identifying visitors or correlating traffic across independent operators.

## Decision

1. **Local operator boundary (full IPs permitted, bounded retention):**
   - `schild.db` events/incidents, the request ring (`reqring`), the local Dashboard (`/api/v0`), and the local Agent API (`/agent/v0`) may store and display full visitor IPs up to `retention.raw_ip_days` (default `14` days; afterwards truncated to IPv4 `/24` and IPv6 `/48`).
   - Integration API (`/integration/v0`) exposes only `/24`/`/48` + per-website keyed pseudonyms by default; full IPs require both the portal key capability `addresses:full` and an explicit session request `addresses: full`.
   - Local GDPR erasure (`privacy/delete`) removes visitor IP records across events, incidents, request ring, and cluster peers (`ClassErasure`). Note: `audit.db` is an admin change log with independent retention (`audit.keep_days`, default 365 days) and is not altered by visitor IP erasure.
2. **External / federated boundary (zero raw IPs):**
   - Signals (`schild.signal/0.3` in `contracts/signal.schema.json`) enforce a strict positive field list plus a recursive forbidden-key check (`ip`, `url`, `headers`, `cookies`, `body`, `host`, `site`, `user_agent`, `email`, `session`, `token`, etc.) and `noLeak` regexes.
   - The released standalone gateway sends zero traffic to labs or relays; all geo lookups are local (DB-IP Lite or operator BYOK IPinfo/MaxMind), and opt-in `bots.verify.fcrdns` defaults to `false`.
3. **Secret redaction before local storage:** Request bodies are never stored in events; query strings and headers redact secret-looking parameters and random tokens (`gateway/internal/platform/redact`).

## Consequences

- **Positive:** Operators have full diagnostic fidelity on their own servers without compromising GDPR compliance or leaking PII to external networks.
- **Trade-offs:** Operators connecting a cloud LLM to the local Agent API must be aware that data read via `/agent/v0` leaves their host to that model provider.
- **Enforcement:** `signal` / `feedback` forbidden-field golden vectors (`T19`), `gateway/internal/platform/redact`, and cluster erasure tests.

## Alternatives Considered

- **Hashing visitor IPs everywhere locally:** Rejected because operators cannot troubleshoot false positives, configure allowlists, or perform Art. 17 erasure without knowing the IP.
- **Sending hashed IPs in federated signals:** Rejected because the IPv4 space (`2^32`) is trivially reversible under any shared key.

## Notes

- **2026-12-24:** `gateway/internal/platform/redact` is `gateway/internal/lib/redact`; the decision stands.

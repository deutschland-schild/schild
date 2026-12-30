---
id: ADR-0005
title: Strict SecLang allowlist subset for untrusted and hub rules
scope: cross-cutting
status: accepted
date: 2026-10-26
supersedes: ""
summary: External rules (CrowdSec Hub virtual patches and future federated network rules) must pass a strict SecLang allowlist validator with zero macros, no IP/host targeting, and catch-all checks.
---

# ADR-0005: Strict SecLang allowlist subset for untrusted and hub rules

## Context

Full ModSecurity SecLang is powerful enough to exfiltrate secrets via `logdata` macros (`%{REQUEST_HEADERS.Authorization}`), disable the WAF (`ctl:ruleEngine=Off`), execute binaries (`exec`), target a specific victim site (`SERVER_NAME`, `Referer`), or block 100% of traffic via catch-all regexes (`@rx .*`, empty `@pm` phrases). Any rule sourced outside the operator's own server is untrusted input.

## Decision

1. **Allowlist-only parser (`contract/seclang`):** External rules are validated against a closed allowlist of variables, operators, transforms, and actions:
   - Request phases only (`phase:1`, `phase:2`); at most 1 `SecRule` plus 3 chained lines (hub profile: up to 8 lines, plus `TX:json_request_body` and `t:uppercase`).
   - Forbidden variables: `REMOTE_ADDR`, `SERVER_NAME`, `GEO`, `TX` (outside hub profile), `REQUEST_HEADERS` without an explicit non-Host/non-forwarding header name.
   - Forbidden operators/actions: `@ipMatch*`, `@geoLookup`, file operators, `@unconditionalMatch`, `ctl`, `allow`, `skip*`, `exec`, `nolog`, and any `setvar` other than raising anomaly score.
   - Static text only in `msg`/`logdata`/`tag` (no `%{...}` macros).
2. **Portable regex & catch-all guard:** `@rx` patterns must pass portable RE2/Python validation, never match the empty string, forbid nested quantifiers and >1,000 counted repetitions, and must not trigger against the benign request corpus (`contracts/seclang-benign-corpus.json`).
3. **Reserved ID ranges:** `crs` (900000–999999, engine 200000–200099), `crowdsec` (60000000–99999999), rule exceptions (1900000–1999999), federated rules (7700000–7799999). Overlapping IDs are rejected at build/sync time.

## Consequences

- **Positive:** Eliminates data exfiltration, remote kill switches, single-site targeting, and parser-differential catch-all rules from external rule feeds.
- **Trade-offs:** A small fraction of upstream CrowdSec Hub rules (e.g. raw SecLang rules) are skipped and reported as `skipped` in status rather than compiled.
- **Enforcement:** Independent Go (`contract/seclang`) and Python (`crosscheck.py`) validators, `seclang` golden vectors, Coraza semantics tests (`mise run //gateway:test:coraza`), and continuous `FuzzValidate` fuzzing in CI (`go-fuzz`).

## Alternatives Considered

- **Denylist filtering of dangerous SecLang directives:** Rejected because SecLang syntax edge cases and Coraza argument trimming make denylists bypassable.
- **Trusting upstream CrowdSec Hub rules blindly:** Rejected because upstream rules are unsigned community YAML files that can introduce syntax bugs or overly broad matchers.

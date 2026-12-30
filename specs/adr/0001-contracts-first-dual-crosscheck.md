---
id: ADR-0001
title: Executable contracts first with independent Go and Python cross-checks
scope: cross-cutting
status: accepted
date: 2026-10-26
supersedes: ""
summary: All wire formats, configs, APIs, and cluster records are defined in contracts/ and verified independently by Go and Python golden vectors.
---

# ADR-0001: Executable contracts first with independent Go and Python cross-checks

## Context

Schild combines multiple components (gateway, embedded dashboards, cluster mesh, and test-lab lab/relay binaries) with strict security invariants on JSON parsing, signatures, SecLang validation, and API payloads. Prose-only specifications drift quickly and hide parser smuggling bugs (duplicate JSON keys, regex engine mismatches, non-canonical base64).

## Decision

1. **Single source of truth in `contracts/`:** Every cross-component interface, configuration schema (`schild.schema.json`, `lab.schema.json`), OpenAPI 3.1 API specification (`contracts/api/`), event format (`events.schema.json`), and cluster record rule is specified in `contracts/` before component code is written against it.
2. **Strict JSON & portable regex:** Parsers reject UTF-8 BOMs, duplicate keys, lone surrogates, trailing data, and nesting deeper than 32. Schema patterns use only syntax where ECMA-262, Go RE2, and Python `re` agree.
3. **Dual independent verification:** The Go reference implementation (`contract/`) and an independent pure-Python implementation (`contracts/tools/crosscheck.py`, sharing zero code) must agree byte-for-byte on both pass/fail and stable error codes across all golden vectors (`mise run //contract:test:vectors`, currently 2,520 vectors).
4. **Embedded artifacts stay synchronized:** `mise run //contract:sync` copies schemas and regenerates bundled OpenAPI JSON documents served by the gateway (`contract/agentapi/openapi.json`, `contract/integration/openapi.json`).

## Consequences

- **Positive:** Catches parser differentials, smuggling vectors, and schema regressions automatically in CI before code ships.
- **Trade-offs:** Interface changes require updating schemas, Go types, Python cross-checks, and golden vectors together.
- **Enforcement:** `mise run //contract:test:vectors` and `go-fuzz` run on every pull request in `.github/workflows/ci.yml`.

## Alternatives Considered

- **Go-only struct tags without schemas:** Rejected because single-implementation checks cannot detect parser smuggling or guarantee OpenAPI accuracy for external API consumers and dashboard mocks.
- **Protobuf / gRPC everywhere:** Rejected for gateway APIs and config files because human-readable JSON/OpenAPI/YAML makes operator debugging, `curl` usage, and coding-agent integration drastically simpler.

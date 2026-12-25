---
id: ADR-0012
title: Release build hardening and CI-only published artifacts
scope: cross-cutting
status: accepted
date: 2026-11-10
supersedes: ""
summary: Release binaries (-tags release) refuse test keys and test profiles, ignore test environment switches, compile without CGO, and are built and signed exclusively by GitHub Actions CI.
---

# ADR-0012: Release build hardening and CI-only published artifacts

## Context

Development and test-lab workflows rely on deterministic `TEST ONLY` Ed25519 keys, `profile: test` (dry-run), and environment overrides (`SCHILD_ALLOW_TEST_KEYS`, `SCHILD_WAF_MAX_EVALS`, `SCHILD_HOST_AGENTS`, etc.). If any of these remained active in production binaries, or if releases were built on developer laptops, supply-chain and runtime security guarantees would break.

## Decision

1. **Static pure-Go builds:** All binaries compile with `CGO_ENABLED=0` and pure-Go dependencies (`modernc.org/sqlite`, `github.com/google/nftables`, etc.) for Linux `amd64` and `arm64`, running as non-root (`uid 65532` in distroless containers, user `schild` with `ProtectSystem=strict` under systemd).
2. **`-tags release` compile-time hardening:**
   - Startup and `schild preflight` refuse any key from `contracts/testkeys`, any key ID prefixed with `test`, the test-lab CA, and `profile: test`.
   - Test/lab environment switches (`SCHILD_ALLOW_TEST_KEYS`, `SCHILD_HOST_AGENTS`, `SCHILD_WAF_MAX_EVALS`, `SCHILD_WAF_QUEUE_WAIT_MS`, `SCHILD_EVENTS_NDJSON_DIR`, `SCHILD_CROWDSEC_HUB_URL`) are ignored in release builds.
   - `schild version` explicitly reports `(release)` vs. `(dev)`.
3. **CI-only releases (`.github/workflows/release.yml`):** Published container images, tarballs, `.deb` packages, signed apt repository metadata, SHA-256 checksums, cosign signatures, provenance attestations, and SBOMs are produced exclusively by GitHub Actions CI — never pushed from local developer builds.

## Consequences

- **Positive:** Eliminates accidental deployment of test credentials/profiles and provides verifiable build provenance from public source to binary.
- **Trade-offs:** Local `mise run //gateway:image:build` builds produce `:dev` images for the host architecture only and cannot be used as release artifacts.
- **Enforcement:** `gateway/internal/core/test/release_test.go`, `mise run //gateway:test` (vets both dev and release tags), and the `image` CI job (which builds `-tags release`, verifies `schild version` reports `(release)`, and runs container + Debian/Ubuntu package smoke tests).

## Alternatives Considered

- **Runtime-only flag to toggle production mode:** Rejected because an accidental environment variable or config typo could weaken a production binary; compile-time `-tags release` removes test-switch code paths completely.

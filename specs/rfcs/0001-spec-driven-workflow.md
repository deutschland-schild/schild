---
id: RFC-0001
title: Three-pillar engineering specs (Features, ADRs, RFCs) & static /specs portal
status: implemented
tier: 2
area: process
issue: ""
pr: "#154"
updated: 2026-12-19
summary: Replaces legacy MVP YAML files, DECISIONS.md, and committed measurement dumps with code-verified Feature Specs, single-topic ADRs, spec-first RFCs, and a static English /specs portal.
---

# RFC-0001: Three-pillar engineering specs (Features, ADRs, RFCs) & static /specs portal

> **Note:** After implementation in PR #154, the static portal URL was renamed from `/specs` to `/developers` (with `301` redirects from `/specs/*` and added rendering for `contracts/*.md` and `specs/ROADMAP.md`). The Git layout `specs/{features,adr,rfcs}` remains unchanged.

## 1. Problem & Goal

During rapid initial prototyping, engineering intent accumulated across 37 chronological `tests/specs/MVP-*.yaml` files (mostly stuck in `ENTWURF`), a 344 KB monolithic `contracts/DECISIONS.md` (with flipped ordering), a 148 KB `contracts/CHANGELOG.md`, and 4.7 MB of committed measurement dumps in `tests/results/`. New human developers and AI agents could not tell which documents reflected shipped code.

This RFC establishes a clean, zero-legacy engineering documentation system with three distinct pillars (`specs/features/`, `specs/adr/`, `specs/rfcs/`) rendered statically under `/specs`.

## 2. Scope & Non-Goals

- **In scope:**
  - Deleting legacy `tests/specs/MVP-*.yaml`, `contracts/DECISIONS.md`, `contracts/CHANGELOG.md`, and committed historical dumps in `tests/results/` (preserving git history).
  - Authoring 17 code-verified Living Feature Specs (`FEAT-01`–`FEAT-17`) in `specs/features/` covering every shipped feature and the test-lab federation prototype.
  - Authoring 12 concise, single-topic ADRs (`ADR-0001`–`ADR-0012`) in `specs/adr/`.
  - Establishing `specs/rfcs/` for future Tier 2/3 change proposals and enforcing all three collections with `scripts/check-specs.py` in CI.
  - Rendering all three pillars statically in English under `/specs` (`noindex, nofollow`, Netlify Deploy Previews on spec PRs).
  - Resolving code, contract, and documentation drift discovered during the codebase audit.
- **Explicitly out of scope:**
  - Rewriting `docs/concept/` strategy essays or refactoring `gateway/internal/` packages (separate RFCs).

## 3. Proposed Behavior & Interfaces

- **Affected directories:** `specs/features/`, `specs/adr/`, `specs/rfcs/`, `site/`, `scripts/check-specs.py`, `.github/workflows/ci.yml`.
- **Static Nuxt routes (`site/`):** `/specs` (hub), `/specs/features` & `/specs/features/[slug]`, `/specs/adr` & `/specs/adr/[slug]`, `/specs/rfcs` & `/specs/rfcs/[slug]`.

## 4. Acceptance Criteria

- **AC-1:** Given `specs/features/*.md`, `specs/adr/*.md`, and `specs/rfcs/*.md`, when `python3 scripts/check-specs.py` runs, then all 17 Feature Specs, 12 ADRs, and RFCs validate with exit code `0`, and missing frontmatter, duplicate IDs, or missing required headings fail non-zero.
- **AC-2:** Given `cd site && npm run generate`, when the static build finishes, then every Feature Spec, ADR, and RFC route exists as static HTML under `site/.output/public/specs/**`, carries `<html lang="en">` and `<meta name="robots" content="noindex, nofollow">`, and is excluded from `sitemap.xml`.
- **AC-3:** Given the repository tree, no legacy `tests/specs/MVP-*.yaml`, `contracts/DECISIONS.md`, `contracts/CHANGELOG.md`, `docs/archive/`, or historical `tests/results/MVP-*` dumps remain in HEAD.
- **AC-4:** Given `mise run //contract:test:vectors` and Go unit tests, all contract golden vectors (Go + Python) and gateway regression tests pass without regressions.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** Public engineering documents only; no secrets, PII, private hosts, or embargoed vulnerability details.
- **Hot-path impact:** Code fixes in this PR fix website-scope allowlist precedence and human-check good-bot bypass / `Challenged` counting with zero new allocations or synchronous I/O.
- **Failure mode & rollback:** Fully reversible via git revert; `/doku` German user URLs remain intact.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [x] Spec, ADR, and RFC validator (`python3 scripts/check-specs.py`)
  - [x] Contract golden vectors (`mise run //contract:test:vectors`)
  - [x] Go unit & regression tests (`go test -short ...`)
  - [x] Static site build & `/specs` HTML/sitemap verification (`cd site && npm run generate && npm run diagrams -- --check`)
- **Living Feature Specs created:** [`FEAT-01`](../features/ingress-and-proxy.md) through [`FEAT-17`](../features/federated-network-prototype.md)
- **ADRs created:** [`ADR-0001`](../adr/0001-contracts-first-dual-crosscheck.md) through [`ADR-0012`](../adr/0012-release-build-hardening.md)

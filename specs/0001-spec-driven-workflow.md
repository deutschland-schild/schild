---
id: SPEC-0001
title: Spec-driven workflow, ADRs, and static /specs portal
status: implemented
tier: 2
area: process
issue: ""
pr: ""
updated: 2026-12-19
summary: Defines the English spec-driven PR workflow, one-file-per-ADR architecture log, legacy archive, and static /specs Nuxt portal.
---

# SPEC-0001: Spec-driven workflow, ADRs, and static /specs portal

## 1. Problem & Goal

During rapid initial prototyping, specifications (`tests/specs/MVP-*.yaml`, 37 files mostly stuck in `ENTWURF`) and architectural decisions (`contracts/DECISIONS.md`, 344 KB with mixed ordering) accumulated as monolithic logs tailored to a single initiator and multi-agent scripts.

As more human developers collaborate alongside AI coding agents, we need a lightweight, enjoyable, spec-first workflow with one clear source of truth per concern: English Markdown specs and ADRs for engineering, machine-verified contracts in `contracts/`, and German user docs in `docs/gateway/`.

## 2. Scope & Non-Goals

- **In scope:**
  - Archiving `contracts/DECISIONS.md` to `docs/archive/decisions-legacy.md` (with a pointer stub at the original path so existing links remain valid) and distilling active invariants into `docs/adr/0000-baseline-invariants.md`.
  - Archiving legacy `tests/specs/MVP-*.yaml` to `docs/archive/mvp-specs/` with a triage summary table.
  - Introducing `specs/` (English feature specs) and `docs/adr/` (one file per ADR) with templates and a CI frontmatter/structure validator (`scripts/check-specs.py`).
  - Rendering `specs/` and `docs/adr/` as a dedicated static English section (`/specs` and `/specs/adr`) inside the Nuxt static site (`site/`), excluded from search indexing (`noindex`), with automatic Netlify Deploy Previews on spec PRs.
  - Updating `AGENTS.md`, `CONTRIBUTING.md`, `DEVELOPMENT.md`, PR/issue templates, and CI checks to reflect the team workflow.
- **Explicitly out of scope:**
  - Rewriting or removing `docs/concept/` or `docs/stories/` (handled separately with URL redirect checks).
  - Pruning historical measurement dumps in `tests/results/` (tracked as a dedicated follow-up cleanup PR).
  - Refactoring `gateway/internal/` packages into vertical feature slices (tracked separately).

## 3. Behavior & Interfaces

- **Repository layout:**
  - `specs/*.md` — Active and completed feature specifications (`SPEC-NNNN`), English Markdown with YAML frontmatter.
  - `docs/adr/*.md` — Architectural Decision Records (`ADR-NNNN`), one file per decision, English Markdown.
  - `docs/archive/` — Read-only historical archive (`decisions-legacy.md`, `mvp-specs/`). Not rendered on the website.
- **Static Nuxt portal (`site/`):**
  - `@nuxt/content` collections `specs` (from `../specs`) and `adr` (from `../docs/adr`) rendered under `/specs/**` with `nitro.preset: 'static'`.
  - Dedicated English layout (`site/app/layouts/specs.vue`) separated from `/doku` while keeping shared brand styling, TOC, and pre-rendered Mermaid SVGs.
  - Status badges (`draft`, `accepted`, `implemented`, `superseded`) and tier/area metadata stay visible (unlike `/doku`, which strips internal status markers).
  - `noindex, nofollow` meta tags and Netlify response headers prevent search engines from ranking internal specs ahead of `/doku`; `writeSitemap` automatically omits `/specs/**` from `sitemap.xml`.
- **Validator & CI:**
  - `python3 scripts/check-specs.py` validates YAML frontmatter, unique IDs, allowed enum values (`status`, `tier`, `area`), and required headings across `specs/` and `docs/adr/`.
  - `site/scripts/netlify-ignore.sh` includes `specs/` so spec PRs trigger Netlify Deploy Previews.

## 4. Acceptance Criteria

- **AC-1:** Given `specs/*.md` and `docs/adr/*.md`, when `python3 scripts/check-specs.py` runs, then valid specs/ADRs pass with exit code `0` and missing/invalid frontmatter fields or duplicate IDs fail with a non-zero exit code and actionable error messages.
- **AC-2:** Given the archived files in `docs/archive/`, when someone follows existing links to `contracts/DECISIONS.md` or `tests/specs/README.md`, then both files exist as concise pointers to `docs/adr/0000-baseline-invariants.md`, `specs/`, and `docs/archive/`.
- **AC-3:** Given `cd site && npm run generate`, when the static build completes, then `site/.output/public/specs/index.html`, `site/.output/public/specs/0001-spec-driven-workflow/index.html`, `site/.output/public/specs/adr/index.html`, and `site/.output/public/specs/adr/0000-baseline-invariants/index.html` exist as pre-rendered static HTML files.
- **AC-4:** Given the generated static site, when inspecting `site/.output/public/sitemap.xml` and `/specs/**` HTML pages, then `/specs/**` pages carry `<meta name="robots" content="noindex, nofollow">` and do not appear in `sitemap.xml`.
- **AC-5:** Given existing contract and Go test suites, when `make contracts-test` and `make test` run, then all checks remain green without regressions.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** Specs and ADRs are public engineering documents in the repository. No secrets, personal data, private hosts, or unpatched vulnerability details may appear in `specs/` or `docs/adr/` (enforced by `.githooks` leak guard and review).
- **Hot-path impact:** None (documentation, CI, and static site build only).
- **Failure mode & rollback:** Fully reversible via git revert; no runtime binaries, schemas, or `/doku` URLs are altered.

## 6. Verification & Documentation

- **Test levels:**
  - [x] Spec & ADR validator (`python3 scripts/check-specs.py`)
  - [x] Contract golden vectors (`make contracts-test`)
  - [x] Go unit tests (`make test`)
  - [x] Static site build & `/specs` HTML/sitemap verification (`cd site && npm run generate`)
- **User documentation updated:** None required (no user-facing gateway behavior changed; `/doku` header gains a subtle `Specs` link next to `API`).
- **ADRs created:** [`ADR-0000`](../docs/adr/0000-baseline-invariants.md)

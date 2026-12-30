---
id: FEAT-02
title: WAF, Rule Repositories & Content-Addressed Exceptions
domain: core
status: live
updated: 2026-12-30
summary: Runs Coraza v3.8.1 with three uniform rule repositories (OWASP CRS 4.31, CrowdSec Hub virtual patches, local rules.d) and content-addressed per-rule exceptions.
---

# FEAT-02: WAF, Rule Repositories & Content-Addressed Exceptions

## 1. Purpose & Scope

Inspects HTTP request phases 1 and 2 in-process via Coraza (`v3.8.1`) with atomic background rebuilds (`Engine.Swap`). Unifies OWASP CRS, CrowdSec Hub virtual patches, and operator SecLang rules behind one repository abstraction and allows narrow, conflict-free per-field rule exceptions.

## 2. Behavior & Rules

- **Three repositories (`contract/rules`):**
  - `crs`: embedded OWASP CRS `v4.31.0`, default `mode block`, `paranoia_level: 1`, `inbound_anomaly_threshold: 5`, `livewire_exception: true`. Anomaly score is recomputed from CRS detection rules only. The repository answer of both APIs has `rules_per_level`, the number of rules at the levels 1 to 4. Neither the list nor the numbers have the CRS rules for responses (from 950000 on): schild inspects requests only, so they never run.
  - `crowdsec`: public CrowdSec Hub virtual patches (`crowdsecurity/appsec-virtual-patching`, `vpatch-*`), image snapshot + background HTTPS updates (`auto_update: true`, `auto_update_interval 1h` ±10% jitter), default `mode detect`, `settling 1d` (new hub updates detect for 24 h before blocking). Validated against `contract/seclang` hub profile; no CrowdSec account or outbound telemetry.
  - `local`: operator `*.conf` files in `local.dir` (`/etc/schild/rules.d`), default `mode block`, reloaded without restart via `schild rules sync local` or `SIGHUP`. Refuses `SecRuleEngine`, `SecRequestBodyAccess`, `SecRequestBodyLimit*`, `ctl:ruleEngine`, `ctl:requestBodyAccess`, `ctl:requestBodyLimit`, `Include`, and IDs inside other repositories' reserved ranges.
- **Repository modes:** `off` (unloaded, no fetch), `detect` (matches recorded as `would_block`, `would_block_reason: source_detect`), `block` (enforces). The settings are the block `waf` of the global option `schild`. A reload can switch `waf.<repo>.mode` live between `detect` and `block`; other WAF changes and transitions across effective `off` are refused and name the key, and a restart applies them. A mode in the Caddyfile is fixed: the dashboard and the agent API show it and refuse to change it (409 `config_limit`). Without one, or with the value `dashboard`, the mode is switched at runtime and holds until `reset_mode`. The module stores them itself, in `schild.db` under `waf_runtime_config_v1`, shares them with the group and takes over once what a version before kept in `settings_overlay_v1`. It makes the settings in force from both (`feature/waf/config`, `WAFConfig` and `WAFRuntimeConfig`). Per-website overrides (`schild { waf { <repo> <mode> } }`) stand in the site block (cannot enable a globally `off` repository).
- **Who decides:** a mode, the paranoia level or the threshold set in the Caddyfile (`schild { waf { … } }`) is fixed. The dashboard and the agent API show it (`mode_source: config`, `fixed`) and answer 409 `config_limit` to a change. What the Caddyfile leaves out, or sets to `dashboard`, can be changed there.
- **Content-addressed rule exceptions (`contract/agentapi/exceptions.go`):**
  - Public `id` is the 64-hex SHA-256 of `(website, path, target, repository)`.
  - Each excepted rule ID is stored as an individual grant (`rule_exceptions_v3`) with reason, author, and timestamp; node-local SecRule numbers (`1900000..1999999`) live in `rule_exception_numbers_v1`.
  - Caps: 256 exceptions / 4,096 total excepted rules per gateway (50 per website via Integration API).
- **Response inspection:** Phases 3 and 4 do not run (CRS `95x` response rules never match).
- **Block response:** Calm German HTML block page (`blockpage`) with `XXXX-XXXX` incident number and `X-Schild-Incident` header, or RFC 9457 problem details for `Accept: application/json`.

## 3. Interfaces & Configuration

- **Config:** `schild { waf { <repo> <mode> } }` in the site block of a website; `waf.eval_timeout`, `waf.max_concurrent_evals`, `waf.queue_wait` next to the repositories in the module `waf`.
- **Config (Caddyfile, `schild { waf { … } }`):** `crs.*`, `crowdsec.*`, `local.*`.
- **CLI:** `schild rules sync local|crowdsec`, `schild rules reset crowdsec`.
- **APIs:** Dashboard `/api/v0/rule-repositories*`, `/api/v0/rules*`, `/api/v0/rule-exceptions*`; Agent `/agent/v0/rules*`, `/agent/v0/rules/test`, `/agent/v0/exceptions*`; Integration `/integration/v0/exceptions*`.
- **Contracts:** [`contracts/crowdsec-hub.md`](../../contracts/crowdsec-hub.md), [`contracts/seclang-subset.md`](../../contracts/seclang-subset.md), [`contracts/rule-effect.schema.json`](../../contracts/rule-effect.schema.json), [`contracts/rule-exception.schema.json`](../../contracts/rule-exception.schema.json).

## 4. Invariants & Acceptance Criteria

- **AC-1:** Switching `detect` ↔ `block` takes effect on the next request without rebuilding Coraza; switching `off` or reloading rules swaps an `atomic.Pointer` with zero errors for in-flight requests.
- **AC-2:** Operator local rules cannot disable the rule engine or body inspection, and invalid local rule files leave the running ruleset intact.
- **AC-3:** Concurrent rule exception creation for the same `(website, path, target)` across two cluster nodes converges to one 64-hex ID containing the union of grants.
- **AC-4:** CrowdSec Hub updates failing schema, SecLang allowlist, or cost checks leave the active ruleset unchanged.
- **AC-5:** The module `schild.waf` runs in every build that has it, also when the Caddyfile does not name it. To run without rules, set every repository to `off`. A build without the module starts and inspects nothing.

## 5. Known Gaps & Non-Goals

- Rules inspecting `RAW_BODY` in CrowdSec Hub see urlencoded and JSON bodies only (`raw_body_partial`); raw SecLang hub rules are skipped.
- Per-website `disabled_rules`, `paranoia_level`, and `inbound_anomaly_threshold` overrides are not built yet (gateway-wide only).

## 6. Code & Verification Map

- **Implementation:** the module `schild.waf` in `gateway/feature/waf/` (contract: `.` and `ruleset/`; `config/`, `internal/engine/`, `internal/registry/`, `internal/rule_exceptions/` for the exceptions, `internal/request_inspection/` for the way of a request through them, `internal/waf_tables/` for the table of the decisions about rules, `internal/for_caddy_config.go` for the modes a website sets in its site block, `internal/rule_hits.go` and `internal/inspection_times.go` for the counts, `caddymodule/`), `gateway/feature/waf_crowdsec/`, `gateway/feature/hot_path/internal/request_path/`, `gateway/internal/lib/decide/`, `gateway/internal/lib/blockpage/`
- **Contracts:** `contract/rules/`, `contract/crowdsec/`, `contract/seclang/`, `contract/agentapi/exceptions.go`
- **Tests:** `gateway/feature/waf/**/*_test.go`, `gateway/feature/waf/test/waf_module_test.go`, `gateway/feature/hot_path/internal/request_path/withoutrules_test.go`, `gateway/caddyplugin/waf_reload_test.go`, `gateway/internal/lib/decide/*_test.go`, `mise run //gateway:test:coraza`, `go-fuzz` (`FuzzValidate`)
- **Related ADRs:** [`ADR-0004`](../adr/0004-unified-rule-repositories.md), [`ADR-0005`](../adr/0005-seclang-allowlist-subset.md), [`ADR-0006`](../adr/0006-content-addressed-rule-exceptions.md)

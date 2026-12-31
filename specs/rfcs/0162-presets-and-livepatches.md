---
id: RFC-0162
title: Versioned Presets and Livepatches per Website
status: draft
tier: 2
area: gateway
issue: "#148"
pr: "#162"
updated: 2026-12-22
summary: Evolves Schild's hardcoded stack presets into declarative, versioned per-website presets bundling version-bound CVE livepatches, hardening rules, narrow field-scoped CRS exceptions, and behaviour limits.
---

# RFC-0162: Versioned Presets and Livepatches per Website

## 1. Problem & Goal

Today, Schild splits application-specific protection across four separate places: generic OWASP CRS rules (`FEAT-02`), global CrowdSec Hub virtual patches applied to every website regardless of stack, hardcoded Go login/rate-limit presets (`gateway/internal/behaviour/presets.go`, `FEAT-05`), and ad-hoc manual exceptions (plus one hardcoded Livewire exception in `gateway/internal/waf/waf.go`).

This causes three concrete problems:
1. **Stack-specific false positives ([#148](https://github.com/deutschland-schild/schild/issues/148)):** Running Schild with OWASP CRS in front of Neos triggers rules `932230`, `932235`, and `932250` on `POST /neos/ui-services/change` inside `json.changes.*.payload.value`, plus friction on `/neos/media/browser`, `/neos/graphql/media-assets`, and `/neosyoastseo/`. Without a vetted preset, operators paste broad snippets (`ctl:ruleRemoveByTag=OWASP_CRS`) that strip WAF protection from entire admin endpoints.
2. **Global instead of version-bound virtual patches:** `rules.crowdsec` runs ~200 virtual patches against every website on the gateway regardless of stack, wasting evaluation budget and leaving European/niche ecosystems (Neos/Flow, TYPO3, Contao, Shopware) under-covered.
3. **Exposed standard surfaces against AI pentest agents:** Autonomous tools such as `openhackai/openhack` probe known install scripts (`/wp-admin/install.php`, `/typo3/install.php`, `/setup`), debug endpoints (`/_ignition/*`, `/telescope/*`, `/_debugbar/*`), PHP uploads, and user enumeration. Closing those paths per stack at the gateway stops exploitation regardless of payload mutation.

This RFC evolves Schild's existing `presets` concept (`behaviour.presets`) into declarative, **versioned per-website Presets** (`schild.preset/0.1`) so operators get precision livepatches, hardening, narrow CRS exceptions, and behaviour presets in one verifiable unit, and ecosystem communities can contribute new stacks (such as Neos) via PR without modifying Go code.

## 2. Scope & Non-Goals

- **In scope:**
  - Declarative `schild.preset/0.1` YAML/JSON contract and Go + Python cross-check (`ADR-0001`, `ADR-0005`), bundling four layers per website:
    1. **Version-bound Livepatches (`vpatches`):** CVE rules gated on `affected` version ranges, auto-retired once `hostcheck` (`FEAT-16`) detects the patched version.
    2. **Positive Hardening (`hardening`):** Production attack-surface reduction rules (install/debug/upload/enumeration paths).
    3. **Narrow, Field-Scoped CRS Exceptions (`exceptions`):** Explicit CRS rule IDs (max 16 per entry) bound to path, method, and field regex (never wildcard `OWASP_CRS` path disables).
    4. **Behaviour & Access Templates (`behaviour`):** Declarative login routes, rate limits, and admin-path templates.
  - Per-website preset assignment in `schild.yaml` (`websites.<site>.presets`) with strict host isolation (`FEAT-04`), keeping existing `behaviour.presets` backwards-compatible.
  - Built-in signed offline baseline presets for **WordPress**, **Laravel (incl. Livewire)**, **Neos**, **TYPO3**, **Nextcloud**, **Drupal**, and **Joomla** (`ADR-0015`).
  - Markers that AI pentest harnesses put on their own traffic (RFC-0163, decision 8), split by what they identify. Markers of the client (a header, a User-Agent) become entries of the bot catalogue and follow the crawler policy of `FEAT-07`, with the same switches as every other bot. Markers in the payload become the built-in preset **`ai-pentest-tools`** without a stack.
  - Version resolution from explicit config, local `hostcheck` (`composer.lock`, `wp-includes/version.php`, WordPress plugins, `ext_emconf.php`, Nextcloud `version.php`), or defensive `version: unknown` fallback.
- **Explicitly out of scope:**
  - Active external fingerprinting or probing of backend applications from HTTP headers/responses.
  - Arbitrary raw SecLang (`Include`, `SecRuleEngine`, `SecRequestBodyLimit`, global `ctl:`) inside presets.
  - Federated Lab-to-Lab livepatch push (`FEAT-17` / `ADR-0016` — connects in Stage 3 once v1 federation ships).

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):**
  - `specs/features/waf-and-rules.md` (`FEAT-02`)
  - `specs/features/websites-and-scope.md` (`FEAT-04`)
  - `specs/features/behaviour-and-rate-limits.md` (`FEAT-05`)
  - `specs/features/audit-log-and-server-check.md` (`FEAT-16`)
  - `specs/features/bots-and-crawlers.md` (`FEAT-07`)
- **Contracts / Schemas / OpenAPI:**
  - New contract `contracts/preset.md`, `contracts/preset.schema.json`, and golden vectors (`contracts/vectors/preset/`), verified by Go + Python (`make contracts-test`).
  - Extend `contracts/config/schild.schema.json` with per-website `presets` entries.
  - `contracts/bot-catalogue.schema.json` (`schild.bot_catalogue/0.2`): optional `header_match` and `default_action` per bot. `contracts/crawler-policy.schema.json`: the fallback to `default_action`. New `bot-match` and `crawler-policy` vectors.
  - Extend `contracts/api/client-dashboard.openapi.yaml` and `contracts/api/gateway-agent.openapi.yaml` for per-website preset read/toggle endpoints.
- **Preset format (`schild.preset/0.1`):**

```yaml
schema: schild.preset/0.1
id: neos                                # unique preset ID ([a-z0-9-])
version: "2026.12.21.1"                 # strictly increasing
ecosystems: ["composer:neos/neos"]      # mapping for hostcheck / composer.lock

hardening:
  - id: neos-block-setup
    title: "Block Neos setup endpoint in production"
    default_state: block                # off | detect | block
    match:
      path_prefix: ["/setup", "/neos/setup"]
    tests:
      must_match: [{ method: GET, path: "/setup/index" }]
      must_pass:  [{ method: GET, path: "/neos/login" }]

exceptions:
  - id: neos-ui-change-payload
    title: "Neos UI change payload (HTML/JSON editor content)"
    requires_admin_context: true
    affected: ">= 7.0"
    match:
      methods: ["POST"]
      path: "/neos/ui-services/change"
      field_regex: '^json\.changes\.\d+\.payload\.value$'
    remove_crs_rules: [932230, 932235, 932250]
    tests:
      must_pass:  [{ method: POST, path: "/neos/ui-services/change", json_field: "json.changes.0.payload.value", sample: "<p>Hello</p>" }]
      must_match: [{ method: POST, path: "/neos/ui-services/change", query: "id=1 UNION SELECT 1" }]

vpatches:
  - id: neos-cve-example-0001
    cve: "CVE-2026-00001"
    affected: ">= 8.0.0, < 8.3.19"
    component: "composer:neos/neos"
    expires_on_patch: true              # auto-retired once hostcheck reports >= 8.3.19
    default_state: detect               # settling period as in crowdsec-hub
    rule:                               # declarative matcher tree (same grammar as crowdsec-hub.md)
      and:
        - { zones: [URI], match: startsWith, value: "/neos/example" }
        - { zones: [ARGS], match: contains, value: "../" }
    tests:
      must_match: [{ method: GET, path: "/neos/example", query: "f=../../etc/passwd" }]
      must_pass:  [{ method: GET, path: "/neos/example", query: "f=image.png" }]

behaviour:
  admin_paths: ["/neos", "/neos/*"]
  login_routes:
    - { path: "/neos/login", method: POST, user_fields: ["__authentication[Neos][Flow][Security][Authentication][Token][UsernamePassword][username]"], failed_statuses: [200, 401, 403] }
  rate_limits:
    - { name: login, route: "/neos/login", methods: [POST], limit: 10, per: 1m, burst: 10, recommended: block }
```

- **AI pentest tools, with the logic of bots and crawlers (`FEAT-07`):**
  - **Source of the markers:** `openhackai/openhack` at commit `2789ead` and `BaaRai/ARTEX` at commit `f72dd7b`, read on 2026-12-22. The tools set these markers so that the owner of a target can recognise the traffic. Anyone who edits the code can remove them, so a match is a signal and replaces no other control.
  - **Client markers are bots.** Two new entries in the bot catalogue, category `security_scanner`:

    | Bot ID | Matches | Default |
    | --- | --- | --- |
    | `openhack` | header `X-OpenHack-Engagement` is present, or the User-Agent contains `(compatible; security-assessment)` | `block` |
    | `artex` | the User-Agent contains `ARTEX-Assessment/` | `block` |

  - **Two small contract changes make this possible:**
    1. `header_match`: a bot entry can name request headers whose presence identifies the bot. Today the catalogue matches the User-Agent only.
    2. `default_action`: a bot entry can ship with `block`. Today an absent key in the crawler policy always allows. New order: rule for the bot, then rule for its category, then the `default_action` of the bot, then allow. The 307 existing entries carry no `default_action`, so nothing changes for them.
  - **Attack tools in the catalogue block by default too (decision 7):** `sqlmap`, `Nuclei`, `Nikto`, `ffuf`, `gobuster`, `DirBuster`, `Wfuzz`, `WPScan`, `masscan`, `ZGrab` and `Nmap` get `default_action: block`. The other entries of `security_scanner` stay on allow.
  - **Same switches as every bot.** The operator sees `openhack` and `artex` in *Website › Crawler* and in the Agent API, sets allow or block per website, and a bot rule overrides the category rule. The allowlist, the test profile (`would_block`) and the early evaluation before behaviour and WAF apply unchanged. An operator who ordered a pentest sets the bot to allow for that website.
  - **`HeadlessChrome` needs no rule.** `headless` is an automation token of the catalogue already, so such a client counts as `likely_automated`.
  - **Payload markers are a preset.** The crawler policy sees the client, not the body. The built-in preset `ai-pentest-tools` (no stack, every website) therefore keeps two rules in the `hardening` layer, both adjustable through `rules`:

    | Rule ID | Match | Default |
    | --- | --- | --- |
    | `openhack-inbox-signup` | a request parameter contains `@inbox.openhack.com` | `detect` |
    | `oob-callback-domain` | a request parameter or body contains a public callback host (`webhook.site`, `oast.*`, `interact.sh`, `dnslog.cn`, `burpcollaborator.net`) | `detect` |

  - **Link to RFC-0163:** A blocked or would-block request of `openhack` or `artex` and each match of a preset rule count as one pacing hit for the client key.

- **CLI / Config / UI (`schild.yaml`):**

```yaml
websites:
  cms.example:
    presets:
      - id: neos
        version: auto                   # auto (hostcheck) | "8.3.18" | unknown
        hardening: block                # off | detect | block
        vpatches: block                 # off | detect | block
        exceptions: on                  # on | off
        disabled: []                    # disable individual rule/exception IDs
        rules: {}                       # state per rule ID: off | detect | block

presets:                                # gateway-wide: applies to every website
  - id: ai-pentest-tools                # active without this entry; listed here only to change it
    hardening: block                    # off | detect | block (upper limit for all rules of the layer)
    rules:
      oob-callback-domain: block        # raise a rule that only counts by default
```

- **Defaults ship, every rule stays adjustable:**
  - A preset brings a `default_state` per rule. Without any config the defaults apply.
  - `rules` sets the state of one rule ID. `disabled` stays as the short form of `off`. The layer switch (`hardening`, `vpatches`) is the upper limit: a layer on `detect` never blocks, whatever a rule says.
  - Order of precedence: website entry, then gateway-wide entry, then the default of the preset.
  - A preset update never changes a local setting. A rule that is new in an update starts in its `default_state`, and the dashboard lists it as new.
  - The dashboard shows each rule of a preset with a switch (off, count, block), the default and the number of matches.
  - Own markers (a header or User-Agent of the operator's choice) are not part of a preset. They are own rules (`FEAT-02`) and survive every preset update.
  - Difference to bots that stays: the crawler policy has two states (allow, block) and lives per website in the dashboard and the Agent API. Preset rules have three states and live in `schild.yaml`. The RFC does not merge the two models.

- **Rollout stages:**
  1. **Stage 1 (directly resolves #148):** `schild.preset/0.1` contract + built-in presets (WordPress, Laravel/Livewire, Neos, TYPO3, Nextcloud) with hardening and field-scoped exceptions per website.
  2. **Stage 2:** Version-bound livepatches evaluated against `hostcheck` (`composer.lock`, `version.php`, WordPress plugins) with automatic retirement on app update and signed out-of-band updates.
  3. **Stage 3:** Migrate hardcoded `presets.go` definitions into declarative `behaviour` sections and connect livepatches to the signed v1 Lab bundle stream.
- **Open decisions for review:**
  1. Keep `rules.crowdsec` running in parallel in Stages 1–2 vs. filtering by preset software tag in Stage 3 (recommended: parallel first).
  2. Strictly allow only explicit CRS rule IDs (max 16) in preset exceptions vs. allowing tag removal on `requires_admin_context: true` paths (recommended: explicit rule IDs only + dashboard prompt to guard admin paths with Access Rules).
  3. Distribute signed preset snapshots before v1 Labs via a cosign-verified `deutschland-schild` GitHub index (recommended: yes).
  4. **Decided by the maintainer (2026-12-22):** when `hostcheck` detects a stack without doubt, the gateway enables the `hardening` and `vpatches` layers of its preset by itself, and the dashboard shows what it enabled. New livepatches still start in `detect` for their settling period. The `exceptions` layer is only suggested and needs a decision of the operator, because an exception removes protection.
  5. Migrate built-in `InternalLivewire` (`waf.go`) into the `laravel` preset while preserving backwards compatibility (recommended: yes).
  6. **Decided by the maintainer (2026-12-22):** the marker rules for AI pentest tools ship with Schild (RFC-0163, decision 8), with defaults that the operator can change. Open inside this decision: whether `openhack` and `artex` block by default or start as allow for one release (recommended: `block`, because the tools publish these markers for exactly this purpose).
  7. **Decided by the maintainer (2026-12-22):** the attack tools that are in the catalogue already get `default_action: block` as well (`sqlmap`, `Nuclei`, `Nikto`, `ffuf`, `gobuster`, `DirBuster`, `Wfuzz`, `WPScan`, `masscan`, `ZGrab`, `Nmap`). Both harnesses run these tools with their stock User-Agents. Measurement and vendor scanners (`Censys`, `Qualys`, `Google-Safety` and similar) stay on allow. The implementation PR reports how often these entries match in the 7-day benign replay.
  8. These markers are the cheap layer. Most operators of such tools will change the header and the User-Agent, so detection that needs no marker is specified in RFC-0163 (agent evidence signals).

## 4. Acceptance Criteria

Each criterion maps 1:1 to automated contract, Go, or test-lab tests in the implementation PR.

- **AC-1:** (Neos UI false positives, #148) Given a website with the `neos` preset enabled, when `POST /neos/ui-services/change` carries HTML/JSON in `json.changes.*.payload.value`, then CRS rules `932230`, `932235`, and `932250` do not block; when an SQLi or RCE payload is sent in the query string or another field of the same endpoint, then the WAF still blocks.
- **AC-2:** (Strict host isolation) Given `cms.example` with `neos` and `blog.example` with `wordpress`, when requests hit `blog.example`, then zero `neos` exceptions apply and zero `wordpress` livepatches run on `cms.example`.
- **AC-3:** (Version gating & auto-retirement) Given a livepatch with `affected: ">= 8.0.0, < 8.3.19"` and `expires_on_patch: true`, when the website version is `8.3.18`, then the livepatch is active; when `hostcheck` or config updates the version to `8.3.19`, then the livepatch deactivates via atomic `Engine.Swap` without restart.
- **AC-4:** (Positive hardening) Given `wordpress`, `laravel`, or `neos` hardening in `block` mode, when a client requests `/wp-admin/install.php`, `/_ignition/execute-solution`, or `/setup/index`, then `0` requests reach the backend regardless of CRS paranoia level.
- **AC-5:** (Strict validation & fail-safe updates) Given a preset containing `SecRuleEngine Off`, `Include`, wildcard `OWASP_CRS` path removal, a catch-all regex, or missing `must_match`/`must_pass` vectors, when validated by Go and Python (`make contracts-test`) or loaded at runtime, then both reject it identically and any running gateway keeps its previous valid ruleset.
- **AC-7:** (AI pentest tools as bots) Given a website with an empty crawler policy, when a request carries `X-OpenHack-Engagement`, a User-Agent with `(compatible; security-assessment)` or a User-Agent with `ARTEX-Assessment/`, then the bot match is `openhack` or `artex` in category `security_scanner`, `0` such requests reach the backend, and Go and Python agree on every new `bot-match` and `crawler-policy` vector; when the website sets the bot to allow, then the request passes; when the website blocks the category `security_scanner` and allows the bot, then the request passes; a request with the stock User-Agent of `sqlmap` or `Nuclei` is blocked on a website with an empty policy and passes when the website allows that bot; an existing bot without `default_action` is allowed as before; an allowlisted address is never blocked.
- **AC-8:** (Adjustable preset defaults) Given the preset `ai-pentest-tools` without config, when a request contains `@inbox.openhack.com` or a public callback host, then it passes and `schild_preset_hardening_matches_total{preset="ai-pentest-tools",action="detect"}` increases; when the gateway-wide entry sets `rules: { oob-callback-domain: block }` and one website sets the same rule to `off`, then the rule blocks on every website except that one; when a preset update arrives, then both settings are unchanged and a new rule starts in its `default_state`; when the layer is on `detect`, then no rule of the layer blocks.
- **AC-6:** (Operational metrics & latency) Given 50 websites with mixed presets in the test lab, when benchmarked, then Prometheus exposes `schild_preset_active{preset}`, `schild_preset_vpatch_matches_total{preset,action}`, `schild_preset_hardening_matches_total{preset,action}`, and `schild_preset_vpatches_retired_total{preset}` without visitor labels, and WAF latency stays within the M1 budget.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** All `hostcheck` version discovery stays strictly local (`ADR-0008`); no installed software versions, plugin lists, or site names ever leave the server. Community presets are untrusted data until verified by schema, SecLang subset allowlist (`ADR-0005`), benign corpus tests, and maintainer/cosign signature.
- **Hot-path impact:** Zero synchronous SQLite writes (`ADR-0002`). Active preset rules compile into the existing in-memory Coraza instance and swap atomically via `Engine.Swap`; scoping livepatches to matching websites and versions reduces per-request rule evaluations compared to global vPatches.
- **Self-declared markers:** The bot entries `openhack` and `artex` and the rules of `ai-pentest-tools` match values that the client chooses. They stop unmodified tools and give the operator a clear incident, and they do not stop a tool whose operator removed the marker. Nobody can use them against a third party, because a match only affects the request that carries the marker and the pacing state of its own client key.
- **Failure mode & rollback:** Malformed updates are rejected before swap and leave the running ruleset intact. Every preset, layer (`hardening`, `vpatches`, `exceptions`), or individual rule ID can be switched to `detect` or `off` per website immediately without restart or Caddyfile edits.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`make contracts-test` — Go + Python agreement on `preset` and `config-schild`)
  - [ ] Go unit + race tests (`make test`, `make gateway-race` — host isolation, version range evaluation, `Engine.Swap`, `hostcheck` `composer.lock` parsing)
  - [ ] Dashboard checks / Playwright E2E (`cd dashboard && pnpm check` — per-website preset picker and `requires_admin_context` hint)
  - [ ] System / load test (`tests/testlab/` — 50-site mixed preset latency and Neos/WordPress/Laravel fixtures)
- **Living Feature Spec(s) to update:** `specs/features/waf-and-rules.md`, `specs/features/websites-and-scope.md`, `specs/features/behaviour-and-rate-limits.md`, `specs/features/audit-log-and-server-check.md`
- **German user docs to update:** `docs/gateway/01-funktionen.md`, `docs/gateway/02-betrieb.md`
- **ADRs created or superseded:** `none` (builds on `ADR-0004`, `ADR-0005`, `ADR-0006`, `ADR-0008`)

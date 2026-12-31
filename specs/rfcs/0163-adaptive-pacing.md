---
id: RFC-0163
title: Detection of and Defence against AI Attack Tools
status: draft
tier: 3
area: gateway
issue: ""
pr: "#163"
updated: 2026-12-22
summary: Detects AI attack tools without relying on their self-declared markers (agent evidence signals, canary decoys with a per-installation secret selection, slow behavioural windows with same-rule counting) and answers with resource-bounded per-client pacing, opaque repeat responses and blocks that follow the client fingerprint, without risking gateway self-DoS.
---

# RFC-0163: Detection of and Defence against AI Attack Tools

## 1. Problem & Goal

Schild's current behavioural scenarios (`FEAT-05`) are tuned for high-rate scanners (`waf_repeat`: 2 distinct rule IDs in 60 s; `path_probing`: 20 distinct 404/403 paths in 60 s). Autonomous multi-agent AI pentest tools such as `openhackai/openhack` and the ARTEX forks bypass these controls in three ways:

1. **Slow cadence & same-rule iteration:** LLM inference spaces requests 5–60 s apart, staying beneath 60 s windows, and `waf_repeat` currently counts only *distinct* rule IDs (`distinct[int]` in `gateway/internal/behaviour/engine.go`), so repeating ten mutations against the same CRS rule never triggers a block.
2. **High-information WAF oracle:** Every block immediately returns `403`/`429` with `X-Schild-Incident`, `Retry-After`, exact pause end time, and RFC 9457 JSON (`gateway/internal/blockpage/blockpage.go`), giving adaptive LLM loops clean binary feedback for iterative bypass generation (identified in `docs/concept/17-forschung-waf-und-ki-angriffe.md`, Recommendation 1).
3. **Zero server-side friction below hard blocks:** Even `account_slowdown` returns `429` immediately, `cgnat`/`mobile`/`tor` addresses are never hard-blocked, and browser PoW (`FEAT-08`) does not cover `POST`/API/`curl` calls.

**Observed tool behaviour.** Read from the public source of `openhackai/openhack` (commit `2789ead`) and of the ARTEX fork `BaaRai/ARTEX` (commit `f72dd7b`) on 2026-12-22, plus two incident reports. Nothing here is measured in our test lab yet, and forks differ.

- **Mixed cadence.** Slow LLM-driven steps alternate with bursts of stock tools (`ffuf`, `sqlmap`, `nuclei`, a headless browser). OpenHack's mapping probe uses 24 threads, paced to the rate of the engagement (default 20 requests/s, proxy default 10). ARTEX has noise profiles of 2, 5 and 20 requests/s per host, and its default profile is `off`, which means no pacing at all. Google reports 27 events in 23 s and runs of 500+ requests that only compare `200` with `403`.
- **The `200`/`403` oracle survives a uniform `403`.** Only a block of the client removes it, because then every request gets the same answer. Stage 1 is therefore the main control, and Stage 3 is a supplement.
- **ARTEX has a built-in loop breaker for WAF blocks.** After repeated `403`/`406` its `waf_differential` tool sends a benign baseline, the blocked probe and up to 24 parser-difference variants (form charsets `ibm037`, `ibm500`, `utf-16`, JSON `\uXXXX` escapes, chunked splitting and extensions, multipart boundary and `Content-Disposition` changes, duplicated parameters). These variants hit the same rule again, so same-rule counting in Stage 1 stops the series after `slow_count` hits. A first probe for RFC-0173 found no variant of the 16 that hid a payload from the rules today, but five that only a CRS policy rule stops, and other parser gaps outside the variants. RFC-0173 (#173) specifies the normalisation stage that stops a variant on the first try.
- **Both tools back off on `429`/`503`, not on `403`.** With a noise profile, ARTEX pauses the host for the `Retry-After` value, at most 60, 30 or 10 s depending on the profile, and retries only bodiless `GET`/`HEAD`/`OPTIONS` up to 3 times. Without a profile it does not back off. OpenHack's mapping probe ignores `Retry-After`, sleeps 2, 4 and 6 s and retries 3 times. The effect of `Retry-After` is real but bounded (see decision 7 and open decision 9).
- **One egress point per run.** Both tools leave through one proxy (ARTEX with up to 4 requests in flight per host), so a per-client concurrency cap applies. OpenHack stops at a time or spend limit, so each delay reduces the coverage of a run.
- **Per-IP state is not enough.** Operators fall back to open proxies after a block, while the client stack stays the same.
- **The tools mark themselves, as long as nobody edits them.** OpenHack sends `X-OpenHack-Engagement: <uuid>` on every request and its mapping probe uses the User-Agent `Mozilla/5.0 (compatible; security-assessment)`. ARTEX offers `ARTEX-Assessment/1.0` as an opt-in User-Agent. Rules for these markers are part of RFC-0162 (decision 8).
- **Decoys land on the tools' path.** OpenHack's mapping probe compares each response with the not-found page of the site, so a decoy that replaces a `404` shows up as a real route.
- **Prompt injection in responses** performed poorly in published tests and stays out of scope. Passive canary credentials did better: an agent that reads a planted credential and uses it identifies itself with almost no false positives.

**Markers are the cheap layer, not the defence.** RFC-0162 blocks the tools by their header and User-Agent. Most operators will change both, and an attacker will. Every control in this RFC therefore works on a tool that sends a current browser User-Agent and no marker. It uses what such a tool cannot remove without losing its function: how it probes, which protocol variants it sends, how many client stacks it runs, how it paces, and what it does with a credential it finds.

This RFC complements versioned Presets & Livepatches (which close known stack attack surface first) by adding slow behavioural windows, resource-bounded pacing, and opaque repeat responses to slow and blind adaptive probing on remaining public/custom endpoints.

## 2. Scope & Non-Goals

- **In scope:**
  - **Stage 1:** Evaluate existing `slow_count` / `slow_window_s` schema fields for `waf_repeat` (including same-rule repeats) and `path_probing` within bounded `CapacityClients` memory.
  - **Stage 2:** Resource-bounded **Smart Pacing** for locally flagged clients: per-client concurrency cap (`max_concurrency: 1`, `SharedFactor = 4` for `cgnat`/`mobile`) plus progressive, uniformly jittered delays in a strictly capped slot pool (fail-fast when full, Coraza transaction closed before waiting).
  - **Stage 3:** **Opaque repeat responses** (`opaque_on_repeat: off | machines | all`) omitting `X-Schild-Incident`, `Retry-After`, and RFC 9457 block reasons on repeat non-browser probes while keeping full local logs and normal first-hit browser UX.
  - **Stage 2b:** Carry pacing state across address changes with the strong client fingerprint of `FEAT-06` (JA4 from a trusted terminator only).
  - **Stage 5:** **Agent evidence signals** (`behaviour.agents`, default `enforce`): marker-independent signals per client, split into confirming signals that block at once and supporting signals that raise the pacing stage and feed the new scenario `agent_pattern`.
  - **Stage 4:** **Canary decoys**, on by default (`behaviour.decoys.mode: off | observe | enforce`, default `enforce`): a secret, per-installation selection of decoy paths that answer with a canary credential. A later request that uses the canary confirms the client.
- **Explicitly out of scope:**
  - Unbounded request-holding tarpits (`time.Sleep` without slot caps or transaction release).
  - Third-party CAPTCHAs / Turnstile (`ADR-0017`) or interactive browser puzzle games.
  - Active prompt injection / hack-back responses in production gateways.
  - Shadow clones of the protected site, generated decoy applications, and decoys that imitate a known honeypot product.
  - Signatures for tool self-identification (`X-OpenHack-Engagement` header, tool User-Agents, callback domains in payloads). They are the built-in preset `ai-pentest-tools` of RFC-0162. This RFC only counts their hits as pacing hits.
  - HTTP normalisation before Coraza (ambiguous charsets, `Content-Type` forms, multipart and duplicate-parameter cases). It is RFC-0173 (#173, `docs/concept/17-forschung-waf-und-ki-angriffe.md`, Recommendation 2). Its rejects and counts are the source of the `protocol_variants` signal here.
  - Inline LLM request classification or replacing application-level authorization checks (IDOR / business logic).

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):**
  - `specs/features/behaviour-and-rate-limits.md` (`FEAT-05`)
  - `specs/features/hard-limits-and-waiting-page.md` (`FEAT-03`)
  - `specs/features/browser-check.md` (`FEAT-08`, optional Stage 3 trigger)
  - `specs/features/distributed-waves.md` (`FEAT-06`, fingerprint reuse for Stage 2b)
- **Contracts / Schemas / OpenAPI:**
  - Extend `contracts/config/schild.schema.json` (`behaviour.pacing`, `behaviour.decoys`) and golden vectors (`config-schild`).
  - Extend `contracts/events.schema.json` with `schild.decoy.hit.v1` and `schild.decoy.canary_used.v1` (no IP, no canary value, no path outside the local log).
  - Update `contracts/api/client-dashboard.openapi.yaml` for slow-window thresholds and pacing controls.
- **Component 1 — Slow windows (`gateway/internal/behaviour/engine.go`):**
  - `waf_repeat`: keep fast window (2 distinct rules in 60 s across >= 2 requests) and add slow window default `5` blocking-intent WAF hits in `1800 s` (30 min), **counting repeats of the same rule ID**.
  - `path_probing`: keep fast window (20 distinct 404/403 paths in 60 s) and add slow window default `50` distinct 404/403 paths in `1800 s` (probe paths keep 5x weight).
  - Synchronizes across cluster nodes via existing `gateway/internal/behaviour/shared.go`.
- **Component 2 — Resource-bounded Smart Pacing (`gateway/internal/gate/`):**
  - Local in-memory pacing state per client key (`IPv4 /32`, `IPv6 /64`, decays after 15 min without hits), triggered from the 2nd WAF hit in the slow window, 50 % of slow `path_probing`, or scenario hits on `cgnat`/`mobile`/`tor`. Unflagged clients pay `0 ms`.
  - **Concurrency cap:** Flagged client keys may hold at most `max_concurrency` (`1`; `4` for `cgnat`/`mobile`) in-flight request in the gate; excess concurrent requests fail immediately without WAF work (`429`; `503` waiting page/problem for shared networks).
  - **Progressive jittered delay (on stopped/probing responses only):** Stage 0 (0–1 hits): `0 ms`; Stage 1 (2 hits): `1–3 s`; Stage 2 (3–4 hits): `4–8 s`; Stage 3 (>= 5 hits / active block / shared-net trigger): `8–15 s` (`max_delay_ms: 15000`, hard ceiling `30000`).
  - **Slot pool invariants:** Coraza transaction (`tx.Close()`) and body spool files MUST close before waiting; max `1` delay slot per client key and max `max_slots` gateway-wide (`clamp(max_waiting / 16, 32, 512)`, `256` at 2 GiB); overflow fails fast without waiting; `r.Context().Done()` cancels immediately.
  - Allowlisted IPs, `TrustedProxy`, released clients, and verified good bots are exempt. Clean forwarded page loads on `cgnat`/`mobile` are never artificially delayed.
- **Component 3 — Opaque repeat responses (`gateway/internal/blockpage/`):**
  - First browser hit (`Sec-Fetch-Mode: navigate` or `Accept: text/html`) keeps the calm block page with incident ID.
  - Repeat non-browser hits at pacing stage >= 2 (`opaque_on_repeat: machines`) receive a uniform `403` with minimal neutral body and no `X-Schild-Incident`, no `Retry-After`, and no RFC 9457 `blocked`/`paused` detail. Local event logs and dashboard keep full diagnostics.
  - Every `429` (concurrency cap, pause) keeps a `Retry-After`, also in opaque mode. The value is drawn uniformly from 30 to 90 s and says nothing about the real end of the pause.
- **Component 4 — Fingerprint carry-over (`gateway/internal/gate/`, `gateway/internal/feature/behaviour/fingerprint.go`):**
  - A pacing stage >= 2 is also stored under the JA4 fingerprint when a trusted terminator supplies one (`behaviour.distributed.fingerprint.ja4_header`). A new address with the same JA4 and at least one own WAF or probe hit starts at the stored stage instead of stage 0.
  - The low-entropy header-set hash never carries state on its own, because many clean browsers share it.
  - A browser User-Agent on a non-browser JA4 counts as one extra pacing hit when it comes with a WAF or probe hit. It never triggers anything alone.
  - Fingerprints stay keyed local IDs as in `FEAT-06` and are discarded with the pacing state (15 min without hits).
- **Component 5 — Canary decoys (`gateway/internal/feature/decoy/`, on by default):**
  - **Default:** `mode: enforce` on new and existing installations, from the first start, because AI-driven probing is everyday traffic and most operators never change a default. Decoys do not wait for the 14-day learning period. That period lets the behavioural scenarios learn what is normal for a site. The use of a canary needs no baseline, so it blocks at once, like the Core Rule Set and the protective limits. Only `profile: test` stays observe-only. `mode: off` disables decoys at once without a restart.
  - **Design rule:** The source is public, so the decoy pool is public. Detection must not depend on a secret list in the repository. Three things stay secret per installation: which pool entries are active, the operator's own decoy paths, and the canary values.
  - **Pool:** A built-in list of at least 64 paths that no visitor requests and that agents and scanners look for (exposed environment files, backup and dump files, debug and config routes). An attacker who skips the whole pool gives up these reconnaissance paths, which is an acceptable result.
  - **Secret selection:** Each site activates `active_count` pool entries (default `8`), chosen by a keyed hash over site, path and rotation epoch with a secret that exists only on the installation (shared inside a cluster so all nodes agree). The selection is stable within an epoch (`rotate_days`, default `7`), so repeating a request does not expose a decoy. Two installations activate different entries.
  - **Operator paths:** `paths` adds site-specific decoys that appear in no repository. This is the strongest variant and the dashboard recommends it.
  - **Never shadows the site:** A decoy only replaces an upstream `404`. The gateway forwards the request first. Any other upstream answer passes unchanged, so a real route always wins and the response timing matches the backend.
  - **Response:** A plausible file body with a canary credential, the header set of a normal forwarded response, no `X-Schild-*` header. Body templates vary by the installation secret, so decoy bodies are not a signature of Schild.
  - **Canary value:** Self-authenticating and stateless: a random nonce plus a keyed MAC over nonce and epoch, formatted like an ordinary API key. The gateway can verify it from any address without a table of issued values. The canary grants no access to anything.
  - **Signals:** A decoy hit sets pacing stage 2 for the client key. A valid canary in `Authorization`, a cookie, or a credential-like parameter of a later request confirms the client: the gateway blocks the client key and its JA4 for the normal block duration and records one incident. On `cgnat`/`mobile`/`tor` the block applies to the JA4 and to requests that carry the canary, never to the address.
  - **Cost:** The gateway looks for canary candidates only while decoys were served in the current or previous epoch, in a bounded number of header and parameter values per request.
  - **Exemptions:** Allowlisted IPs, `TrustedProxy`, released clients and verified good bots never receive a decoy. Decoy paths are not listed in `robots.txt` and not linked from any page.
  - **No instructions in the body:** Decoy responses contain no text addressed to a model and no executable content.
- **Component 6 — Agent evidence signals (`gateway/internal/feature/behaviour/`, on by default):**
  - **Principle:** No signal reads a value that the client chooses freely as its identity (User-Agent text, marker header). Each signal is explainable: the incident and the dashboard name the signals that fired. There is no opaque score and no model in the request path.
  - **State:** Per client key and, where a trusted terminator supplies it, per JA4. Bounded like the pacing state, in memory, discarded after the slow window. Clean requests cost one map lookup.
  - **Confirming signals.** One of them blocks the client key and its JA4 for the normal block duration. `canary_used` does so from the first start, without the learning period (decision 6). For the other two see open decision 10. On `cgnat`/`mobile`/`tor` the block applies to the JA4 and the session, never to the address.

    | Signal | Fires when | Why a tool cannot avoid it |
    | --- | --- | --- |
    | `canary_used` | a valid canary arrives as a credential (Component 5) | using found credentials is the purpose of the step |
    | `protocol_variants` | after a WAF block, one client sends at least 2 distinct rare protocol features within the slow window: a form or JSON body in `ibm037`, `ibm500` or `utf-16`, an unknown extra parameter in `Content-Type`, a quoted charset, a changed case or whitespace in a multipart part header, `\uXXXX` escapes for plain ASCII letters in JSON. RFC-0173 defines the full list (its checks marked as variants). Chunk extensions are not on it, because Go `net/http` discards them before the gate runs. Requests with `Sec-Fetch-Site: cross-site` never count, so a hostile page cannot get a visitor blocked | this is ARTEX's `waf_differential` series, and any parser-difference bypass needs these features |
    | `session_across_stacks` | one session cookie (keyed hash, learned cookie name of `FEAT-06`) arrives from at least 2 distinct client stacks, and one of them has a WAF or probe hit | an agent logs in with a browser and replays the session with `curl`, Python or a scanner |

  - **Supporting signals.** Each counts as one pacing hit. At least `3` distinct supporting signals from one client within the slow window trigger the scenario `agent_pattern` (mode `block`, thresholds editable, learning period as for every scenario).

    | Signal | Fires when |
    | --- | --- |
    | `stack_mix` | at least 3 distinct client stacks (JA4, else header-set hash) from one client key within 10 min, together with a WAF or probe hit. Never on `cgnat`/`mobile`/`tor`, where many stacks behind one address are normal |
    | `attack_breadth` | blocking-intent hits in at least 3 distinct CRS attack classes (for example SQL injection, XSS, command injection, path traversal, SSRF) within the slow window |
    | `even_pacing` | at least 30 requests to at least 10 distinct paths whose gaps vary by less than 20 % (a token bucket spaces requests evenly, people and browsers do not) |
    | `schema_discovery` | requests for at least 3 API description or debug paths that the site does not serve (`/openapi.json`, `/swagger.json`, `/api-docs`, `/graphql` and similar), followed by requests to at least 10 paths never linked by the site |
    | `stack_inconsistency` | a browser User-Agent on a non-browser JA4 or without the request headers every current browser sends (the stage-0 inconsistency check of `FEAT-06`), together with a WAF or probe hit |
    | `id_walk` | one client requests at least 20 distinct numeric or UUID values in the same route position within 10 min and at least half answer `401`/`403`/`404` (default `observe`) |
    | `decoy_hit` | a decoy path was requested (Component 5) |
    | `tool_marker` | a bot match `openhack` or `artex`, an attack tool of the catalogue, or a rule of the preset `ai-pentest-tools` (RFC-0162) |

  - **Thresholds are starting values.** The numbers above come from the source of the tools and from published rules, not from our traffic. The test lab calibrates them before the defaults ship (section 6).
  - **Response ladder:** supporting signal: pacing stage plus 1. `agent_pattern`: block as a scenario. Confirming signal: block at once, also by JA4, and the session cookie that carried the signal is refused for the block duration.
  - **Per-signal switch:** each signal has `off | observe | on`. `observe` records and shows the signal and changes nothing.
  - **Exemptions:** allowlisted IPs, `TrustedProxy`, released clients and verified good bots. A one-click Release clears all signals of a client.
- **CLI / Config / UI (`schild.yaml`):**

```yaml
behaviour:
  scenarios:
    waf_repeat:
      mode: block
      thresholds:
        count: 2
        window_s: 60
        slow_count: 5
        slow_window_s: 1800
    path_probing:
      mode: block
      thresholds:
        count: 20
        window_s: 60
        slow_count: 50
        slow_window_s: 1800
    agent_pattern:
      mode: block
      thresholds:
        count: 3                  # distinct supporting signals of one client
        window_s: 1800
  pacing:
    mode: enforce                 # off | observe | enforce
    max_concurrency: 1            # concurrent requests per flagged client (cgnat/mobile: *4)
    max_delay_ms: 15000           # hard cap per response (0..30000)
    max_slots: 0                  # 0 = derived from memory (32..512)
    during_learning: true         # pace within the 14-day learning period (blocks of the scenarios stay off)
    opaque_on_repeat: machines    # off | machines | all
    carry_fingerprint: true       # reuse the pacing stage for a known JA4 on a new address
  agents:
    mode: enforce                 # off | observe | enforce
    signals:                      # per signal: off | observe | on
      protocol_variants: on
      session_across_stacks: on
      stack_mix: on
      attack_breadth: on
      even_pacing: on
      schema_discovery: on
      stack_inconsistency: on
      id_walk: observe
  decoys:
    mode: enforce                 # off | observe | enforce (no learning period; profile test: observe)
    active_count: 8               # pool entries active per site, chosen with the local secret (0..32)
    rotate_days: 7                # the selection and the canary keys change per epoch (1..90)
    paths: []                     # operator-defined decoy paths, never part of the public pool
```

- **Open decisions for review:**
  1. **Decided by the maintainer (2026-12-22):** pacing defaults to `enforce`. The gate is the test lab, not an action of the operator: the default ships once AC-2 to AC-5 pass (delay pool cap, no self-DoS, CGNAT safety). Until then the implementation may ship with `observe`.
  2. **Decided by the maintainer (2026-12-22):** `during_learning` defaults to `true`. Within the 14-day learning period the gateway paces (concurrency cap and delays) but the scenarios of this RFC do not block clients. A delay locks nobody out, and a fresh Core Rule Set still has false positives that would make a client block unsafe. This also covers the slow windows of Stage 1: within the learning period their hits pace, after it they block.
  3. Delay only stopped/probing responses on `cgnat`/`mobile`, never clean forwarded pages (recommended: yes).
  4. Use uniform `403` in opaque mode rather than configurable `404` faking (recommended: `403`).
  5. Allow slow `waf_repeat` hits to trigger `humancheck` in `findings` mode in Stage 3 (recommended: optional after measurement).
  6. **Decided by the maintainer (2026-12-22):** canary decoys run in production gateways, are on by default and block from the first start, without the learning period. Recommendation 6 of `docs/concept/17-forschung-waf-und-ki-angriffe.md` changes in this PR: passive decoys in the gateway, injected instructions and tarpits in the test lab only. The implementation PR still needs the test-lab measurement (false confirmations in the 7-day benign replay, AC-9 to AC-11) before the default ships.
  7. **Decided by the maintainer (2026-12-22):** `429` keeps a jittered `Retry-After` without the real pause end (Component 3). The source shows a bounded effect: ARTEX waits at most 60 s per response and only with a noise profile, and OpenHack ignores the header.
  8. **Decided by the maintainer (2026-12-22):** the tool-marker rules ship with RFC-0162, not as code in this RFC: client markers as bots of the catalogue (`openhack`, `artex`, attack tools, all blocking by default), payload markers as the preset `ai-pentest-tools`. Operators of such tools remove markers quickly, so a marker is one supporting signal here (`tool_marker`) and never the only control.
  9. Answer flagged machine clients with a uniform `429` instead of a uniform `403` (this would replace decision 4). Both tools pause on `429`/`503` and not on `403`, and one status for WAF blocks and pauses gives less feedback. Against it: both tools retry a `429` up to 3 times, and a `429` tells a monitoring tool something different than a `403` (recommended: measure both in the test lab, then decide).
  10. Let the confirming signals `protocol_variants` and `session_across_stacks` block from the first start, without the learning period, like `canary_used` (recommended: yes for `protocol_variants`, because legitimate clients do not send two of these features after a block; `session_across_stacks` after the test lab has counted false confirmations, because single-page apps with native companions may share a session).
  11. Keep `agent_pattern` inside the 14-day learning period like the other scenarios (recommended: yes, the supporting signals are statistical; pacing from supporting signals still applies during learning when `pacing.during_learning` is on).

## 4. Acceptance Criteria

Each criterion maps 1:1 to automated tests in the implementation PR.

- **AC-1:** (Slow same-rule escalation) Given `waf_repeat` with `slow_count: 5, slow_window_s: 1800`, when a client sends 5 requests spaced 90 s apart hitting the *same* blocking-intent CRS rule ID, then `waf_repeat` triggers on the 5th request.
- **AC-2:** (Concurrency cap against fan-out) Given a flagged client key with `max_concurrency: 1`, when 20 concurrent requests arrive from that IP, then at most 1 executes in the gate and 19 are rejected immediately with `429` without WAF evaluation, holding at most 1 delay slot.
- **AC-3:** (Delay pool cap & zero self-DoS) Given 2,000 distinct flagged IPs hitting pacing simultaneously in a 2 GiB container, when measured under load, then active delay slots never exceed `max_slots`, memory stays within `FEAT-03` / `ADR-0003` bounds, overflow requests fail fast without sleeping, and clean-traffic p99 latency regresses by less than 10 %.
- **AC-4:** (Transaction release & disconnect cancellation) Given a delayed WAF-blocked request, when entering the delay wait, then `tx.Close()` and body spool release have already completed; when the client disconnects after 50 ms, then the delay slot is freed within 100 ms with zero goroutine leaks.
- **AC-5:** (CGNAT/mobile/Tor safety) Given 1 attacker and 100 clean users behind a single `cgnat` address, when the attacker triggers `waf_repeat` or `path_probing`, then `0` hard blocks occur and clean forwarded page loads experience `0 ms` artificial delay.
- **AC-6:** (Opaque repeat responses) Given `opaque_on_repeat: machines`, when a `curl` client triggers repeat WAF blocks at pacing stage >= 2, then the HTTP response returns `403` without `X-Schild-Incident`, `Retry-After`, or RFC 9457 block reason while the local event log and dashboard record the full incident and rule IDs; a first-hit browser navigation still receives the calm block page with incident ID.
- **AC-7:** (Observe mode & metrics) Given gateway `observe` mode (`profile: test`) or `pacing.mode: observe`, when pacing triggers fire, then zero delays or concurrency rejections are enforced and Prometheus exports `schild_pacing_delayed_total{stage}`, `schild_pacing_slots_active`, `schild_pacing_overflow_total{scope}`, `schild_pacing_concurrency_rejected_total`, and `schild_opaque_responses_total` with zero visitor data in labels.

- **AC-8:** (Fingerprint carry-over) Given a client at pacing stage 3 with JA4 `F` from a trusted terminator, when a request with JA4 `F` arrives from a new address and hits a WAF rule, then it starts at stage 3; a clean request with JA4 `F` from a new address pays `0 ms`; without a trusted `ja4_header` no state is carried.
- **AC-9:** (Secret decoy selection) Given two installations with different secrets and the same site config, when both derive their active decoys, then the sets differ, each set is identical on all nodes of one cluster and stable for the whole epoch, and neither the public pool nor two requests for the same path reveal whether a path is active.
- **AC-10:** (Decoys never shadow the site) Given an active decoy path, when the upstream answers anything other than `404`, then the gateway returns the upstream response unchanged; allowlisted clients and verified good bots receive the upstream `404`.
- **AC-11:** (Canary confirmation) Given `decoys.mode: enforce`, also within the 14-day learning period, and a client that fetched a decoy, when any client sends the canary in `Authorization`, a cookie or a credential-like parameter within the current or previous epoch, then the gateway blocks the sending client key and its JA4, records one incident with full local diagnostics, and exports `schild_decoy_hits_total` and `schild_decoy_canary_used_total` without visitor data; a forged or expired canary has no effect; in `observe` mode nothing is blocked.
- **AC-12:** (`Retry-After` without information) Given a paused or concurrency-capped client, when it receives `429` in any `opaque_on_repeat` mode, then `Retry-After` is between 30 and 90 s and does not correlate with the real end of the pause.
- **AC-13:** (No marker needed) Given OpenHack and the ARTEX fork changed so that they send a current Chrome User-Agent and no marker header, when each runs against the test lab with default config, then no bot match and no preset rule fires, and the run still ends in a block of the client; the report in `tests/results/` gives, per tool and noise profile, the number of requests until the block, the signals that fired, and the findings the tool confirmed before the block. Maintainers set the release threshold from these numbers.
- **AC-14:** (`protocol_variants`) Given a client with one WAF block on a route, when it sends the same request with a `charset=ibm037` body and then with an unknown extra parameter in `Content-Type`, then the gateway blocks the client key and its JA4 at once (within the learning period as open decision 10 settles it); one request with a quoted multipart boundary and no other rare feature blocks nothing; the same two variants with `Sec-Fetch-Site: cross-site` block nothing.
- **AC-15:** (`session_across_stacks`) Given a session cookie first seen with a browser stack, when the same cookie arrives from a second stack that has a WAF or probe hit, then the signal fires, the client is blocked and the cookie is refused for the block duration; the same cookie from two addresses with the same stack fires nothing; the cookie value appears in no log, metric or event.
- **AC-16:** (`agent_pattern`) Given `stack_mix`, `attack_breadth` and `even_pacing` from one client within 1800 s after the learning period, then `agent_pattern` blocks and the incident lists the three signals; two supporting signals only raise the pacing stage; 100 clean users behind one `cgnat` address with different browsers never fire `stack_mix`.
- **AC-17:** (Benign traffic) Given the 7-day benign replay with default config, then confirming signals fire `0` times and `agent_pattern` blocks less than 0.1 % of clients; a monitoring probe that requests one URL at a fixed interval never fires `even_pacing`.
- **AC-18:** (Explainable and adjustable) Given any block from this RFC, then the dashboard shows the signals with time and count, without visitor data in metrics (`schild_agent_signals_total{signal,action}`); a signal set to `observe` is recorded and changes neither pacing nor blocks; Release clears the signals of the client.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** All pacing states and slow-window counters remain strictly local in bounded memory (`ADR-0008`); nothing leaves the server and no visitor identifiers appear in metrics.
- **Hot-path impact:** Zero synchronous SQLite writes (`ADR-0002`). Clean requests perform one O(1) in-memory map lookup (`CapacityClients`) and incur 0 ms delay. Delay slots live outside Coraza transactions and backend connections (`ADR-0003`).
- **Failure mode & rollback:** Delay pool exhaustion fails fast (immediate response without waiting). Every control (`pacing.mode: off`, `opaque_on_repeat: off`, threshold reset) disables immediately without restart or Caddyfile changes.
- **Threat model (required for Tier 3):**
  - *Self-DoS via delay-slot exhaustion (Slowloris amplification):* Mitigated by strict `max_slots` global cap (derived from container memory), max `1` slot per client key, fail-fast overflow, `tx.Close()` before sleeping, and immediate `r.Context().Done()` cancellation.
  - *Upstream proxy / CDN timeout cascade:* A reverse proxy ahead of Schild with short upstream timeouts could emit `504` on long delays. Mitigated by hard schema ceiling `max_delay_ms <= 30000` (default `15000`), disabling pacing on `TrustedProxy` fallbacks, and documenting `max_delay_ms` tuning alongside `trusted_proxies`.
  - *Collateral impact on shared NAT / CGNAT:* Mitigated by `0 ms` on first hit, `SharedFactor = 4` on `max_concurrency`, never delaying clean forwarded traffic on `cgnat`/`mobile`/`tor`, allowlist exemptions, and one-click dashboard Release resetting pacing state immediately.
  - *Distributed single-request IP rotation (residential proxies):* Residual risk explicitly accepted for per-IP pacing; reduced by the JA4 carry-over where a trusted terminator supplies JA4, and mitigated orthogonally by target-based detectors (`behaviour.distributed`) and versioned stack hardening (Presets & Livepatches RFC).
  - *Evasion of the evidence signals by a careful operator:* The source is public, so an attacker knows every signal. Avoiding them has a price that grows with each one: no parser-difference variants (the automated WAF bypass is gone), one client stack only (no scanners beside the browser), irregular pacing (slower runs), no use of found credentials, no schema discovery. A tool that pays all of this behaves like a slow human tester with a real browser. Accepted residual: such a client is not detected here. It still meets the Core Rule Set, the presets and the application's own access control.
  - *Attacker frames a victim:* Every signal needs requests from the client itself. A session cookie that an attacker stole and replays from a second stack fires `session_across_stacks` and refuses that cookie, which logs the victim out. This is the intended reaction to a stolen session, and the dashboard names it as such.
  - *Privacy of the new state:* Session cookies and stacks are stored as keyed hashes with a per-process key, only in memory, only for the slow window, and never leave the server (`ADR-0008`). Events and metrics carry signal names and counts only.
  - *Decoy enumeration from the public source:* An attacker reads the pool and avoids it, or compares installations. Mitigated by the keyed per-installation selection, operator-defined paths, the upstream-first rule (same timing and headers as a real `404` path) and epoch rotation. Accepted residual: an attacker who avoids every pool path is not detected by decoys and loses those reconnaissance paths.
  - *Decoys as a fingerprint of Schild:* Identical decoy bodies on many sites would mark Schild installations. Mitigated by body templates keyed with the installation secret and by the absence of Schild headers on decoy responses.
  - *False confirmation (higher weight because decoys are on by default):* A legitimate security scanner, a monitoring tool or an AI integration of the operator fetches a decoy. A decoy hit alone only sets pacing stage 2. A block needs the use of the canary as a credential. One published study saw a legitimate LLM agent take such a bait, so the dashboard shows each confirmation with a one-click Release, and the operator's own tools belong on the allowlist.
  - *Canary forgery and replay:* The MAC with the installation secret prevents forged canaries. A third party who obtains a real canary can only cause a block for its own client key.
  - *Legal position of deception:* A decoy is a file with an invalid credential on the operator's own server. It runs no code on the client, contains no instructions for a model and collects no additional data. Counter-exploitation and injected instructions stay out of scope.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`make contracts-test` — `config-schild` slow-window and pacing schema/semantic checks)
  - [ ] Go unit + race tests (`make test`, `make gateway-race` — `synctest` timer tests for jittered delays, slot-pool overflow, disconnect cleanup, same-rule slow window)
  - [ ] Dashboard checks / Playwright E2E (`cd dashboard && pnpm check`)
  - [ ] Marker-free adversaries (`tests/adversaries/`): the same two harnesses with the marker header removed and a current Chrome User-Agent, one run per noise profile, for AC-13. This is the main measurement of the RFC. The builders of the signals do not run it or set its thresholds.
  - [ ] Threshold calibration: the starting values of Component 6 against the 7-day benign replay (AC-17) and against recorded runs of the adversaries. The calibrated values replace the starting values in the feature spec.
  - [ ] Real harnesses as adversaries (`tests/adversaries/`): one ARTEX fork and OpenHack run as external, unmodified containers against the test lab (both are AGPL-3.0, so no code is copied into this repository). Measured per run with and without each stage: confirmed findings, routes tested, requests until the first block, wall time and model spend. The ARTEX run includes its `waf_differential` tool and one run per noise profile. The numbers go to `tests/results/`, decide open decision 9 and gate the default of the decoys (decision 6).
  - [ ] System / load test (`tests/testlab/` & `tests/adversaries/` — mixed-cadence AI agent simulation (slow LLM steps plus tool bursts), 2,000-IP delay-pool flood in 2 GiB container, CGNAT collateral test, 7-day benign replay < 0.1 % FP)
- **Living Feature Spec(s) to update:** `specs/features/behaviour-and-rate-limits.md`, `specs/features/hard-limits-and-waiting-page.md`, `specs/features/distributed-waves.md`
- **German user docs to update:** `docs/gateway/01-funktionen.md`, `docs/gateway/02-betrieb.md` (both with the implementation PR, including how to switch decoys off and how to allowlist own scanners); `docs/concept/17-forschung-waf-und-ki-angriffe.md` (Recommendation 6, in this PR)
- **ADRs created or superseded:** New ADR planned in implementation PR (bounded delay-slot isolation outside WAF transactions, extending `ADR-0003`)

## 7. References

Material behind the observations in section 1: the public source of both tools, vendor research and preprints. None of it was measured on Schild.

- ARTEX fork source, commit `f72dd7b` (`egress/egress.go`, `egress/checkpoint.go`, `wire/waf_evasion.go`, `docs/scanner-user-agent.md`): <https://github.com/BaaRai/ARTEX>
- OpenHack source, commit `2789ead` (`src/harnesses/pentest/engine/`: `src/ph4/marker.py`, `src/ph4/assets/recon_probe.py`, `docker/egress_proxy.py`): <https://github.com/openhackai/openhack>
- ARTEX source review by a third party: <https://www.exaforce.com/blogs/inside-artex-technical-teardown>
- ARTEX in incidents (burst timing, `200`/`403` probing, callback domains): <https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks>
- Canary credentials with revocation, and the false positive with a legitimate agent: <https://arxiv.org/abs/2611.19295>
- Decoys and honeytokens as confirmation, tarpit delays: <https://arxiv.org/abs/2611.07611>
- Weak results of prompt injection against agents: <https://arxiv.org/abs/2611.12386>
- Deception measures sorted by legal risk, honeypot detection in an ARTEX fork: <https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/>
- Behavioural indicators of agentic frameworks (several client families from one source, even request gaps, three attack kinds within a minute; MIT, untested against captured intrusions): <https://github.com/ThreatDefence/agentic-attack-detections>

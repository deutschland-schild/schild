---
id: RFC-0173
title: Strict HTTP Normalisation before Coraza
status: draft
tier: 3
area: gateway
issue: ""
pr: "#173"
updated: 2026-12-22
summary: Adds a contract-defined normalisation stage in front of Coraza that rejects ambiguous requests, reframes bodies and hands every remaining reading of a request to the rules, so that the WAF and the backend parse the same request, with one switch per check, gateway-wide and per website.
---

# RFC-0173: Strict HTTP Normalisation before Coraza

## 1. Problem & Goal

A WAF and a backend that parse one request in two ways give an attacker a bypass that needs no new payload. The WAFFLED paper (Akhavani et al., ACSAC 2025) measured this class: 1207 bypasses across five WAFs, ModSecurity with CRS 3.0 at paranoia level 1 among them. The ARTEX fork `BaaRai/ARTEX` (commit `f72dd7b`, `wire/waf_evasion.go`) automates it. After repeated `403`/`406` its `waf_differential` tool sends a benign baseline, the blocked probe and 16 deterministic variants, each on a fresh connection, and reports which variant passed. `docs/concept/17-forschung-waf-und-ki-angriffe.md` lists HTTP normalisation before Coraza as Recommendation 2. RFC-0163 detects the series after a block (`protocol_variants`). It does not stop a variant that passes on the first try. This RFC closes that gap.

**What the gateway does today.** Read from `origin/main` on 2026-12-22.

- **Engine.** Coraza `v3.8.1` and OWASP CRS `v4.31.0` (`gateway/go.mod`), paranoia level 1, anomaly threshold 5 (`FEAT-02`). Coraza runs in `DetectionOnly`. The gate decides per repository (`gateway/internal/hotpath/waf/waf.go`).
- **Body processors.** Coraza picks `URLENCODED` or `MULTIPART` from a prefix of the first `Content-Type` value. Rules `200000`, `200001`, `200006` and `200007` pick `XML` and `JSON`. Every other type gets no processor, so the rules read no body argument (`internal/corazawaf/transaction.go` of Coraza, `waf.Directives`).
- **Hard limits that act in every mode.** Body size by class (`text`, `multipart`, `raw` at 128 KiB), compressed bodies (`415`), argument count, JSON depth 64, broken JSON, a second top-level JSON value, a multipart form without a usable boundary (`waf.Precheck`, `waf.checkStructure`, `contracts/body-limits.md`). Rules `200002` and `200003` turn a parser error of Coraza into `body_unparseable`.
- **Policy stops that come from the CRS only.** `920420` (type allowlist), `920470` (`Content-Type` syntax), `920480` (charset allowlist), `920530`, `920620`, `920170`, `920340`, `922100` to `922130`. They are anomaly rules of 5 points. They stop a request only while `rules.crs.state` is `block`, the rule is not disabled and no exception removes it. A website with the CRS in `detect` or `off` loses all of them.
- **Framing.** Go `net/http` parses the request for Caddy. It decodes chunked bodies, discards chunk extensions, rejects two differing `Content-Length` values, two `Host` headers, whitespace before the colon and unknown transfer codings. The gate forwards the body that Coraza buffered (`gate.handover`).
- **Path.** Coraza reads the raw request target, with `#` escaped. The access lock checks the raw and the escaped path. The presets match a cleaned path (`behaviour.canonPath`). There is no single canonical path for all matchers.

**The 16 ARTEX variants against today's stack.** The values come from a probe by the author against the `waf` package of `origin/main` behind a Go `net/http` server, with a reflected XSS payload. It is not a test-lab measurement and it says nothing about a PHP backend. Section 6 replaces it.

| Variant | What ARTEX sends | Today | Backend reading |
| --- | --- | --- | --- |
| `charset_ibm037`, `charset_ibm500` | form body in EBCDIC, `charset=ibm037` or `ibm500` | rejected by `920480`, for a benign body too. CRS only | to be measured. `ibm500` was probed with the table of `ibm037` |
| `charset_utf16be`, `charset_utf16le` | form body in UTF-16 without BOM | rejected by `920480` and `920270`. CRS only | to be measured |
| `content_type_quoted_charset` | `charset="utf-8"` | passes as a form. Coraza read the payload and the CRS blocked it | to be measured |
| `content_type_extra_param` | appends `; x-ark=1` | rejected by `920470`, for a benign body too. CRS only | to be measured |
| `json_unicode_escape` | `\uXXXX` on sensitive keys and values | passes. Coraza decoded the escapes and the CRS blocked the payload | same value after decoding (RFC 8259) |
| `chunked_split` | chunks of 1 byte | normalised. `net/http` decodes the chunks and the CRS blocked the payload | never sees the client's chunks |
| `chunked_extensions` | chunks of 2 bytes with `;x=1` | normalised. `net/http` discards the extension | never sees the extension |
| `multipart_quoted_boundary` | `boundary="..."` | passes. Coraza parsed the form and the CRS blocked the payload | to be measured |
| `multipart_disposition_case` | `cOnTeNt-DiSpOsItIoN:` | passes. Same result | to be measured |
| `multipart_disposition_whitespace` | four spaces after the colon | passes. Same result | to be measured |
| `hpp_query_benign_first`, `hpp_query_blocked_first` | the parameter twice in the query | passes. Coraza hands both values to the rules and the CRS blocked the payload | PHP keeps one value, to be measured |
| `hpp_body_benign_first`, `hpp_body_blocked_first` | the parameter twice in the form body | passes. Same result | PHP keeps one value, to be measured |

Five variants stop at a CRS policy rule. Two are normalised by the framing layer. Nine reach Coraza in a form that Coraza read like the plain request in this probe. No variant hid the payload from the rules. This holds for one payload, one paranoia level and the default CRS state.

**Gaps the same probe found outside the 16 variants.** Each passed with a CRS score below the threshold.

1. A JSON body sent as `application/x-www-form-urlencoded` with an SQL injection in a string scored 0. Coraza parsed it as a form. A backend that decodes the raw body as JSON reads the injection.
2. A JSON body sent as `application/xml` or `text/xml` scored 0 and raised no parser error.
3. An overlong UTF-8 sequence in the query scored 3 (`920250`).
4. A multipart form with bare LF line ends, with data before the first boundary, or with `name*=utf-8''...` parsed without error.
5. A request with both `Transfer-Encoding: chunked` and `Content-Length` was accepted. `net/http` removes the `Content-Length` before the handler runs.
6. PHP turns dots and spaces in parameter names into underscores (PHP manual). A rule or livepatch that names one argument does not match `user.name` when the backend reads `user_name`.
7. A JSON string with a lone surrogate escape passed. RFC 8259 calls the behaviour of receivers unpredictable.

**Goal.** One stage in front of Coraza gives each request a single reading that the WAF and the backend share. Where that is not possible, the stage rejects the request or hands every reading to the rules. The stage does not depend on the state of a rule repository. It is on by default, and every check has its own switch.

## 2. Scope & Non-Goals

- **In scope:**
  - A normalisation contract with golden vectors that Go and Python agree on (`ADR-0001`).
  - A stage in the gate with three actions: reject, reframe and inspect all readings.
  - Checks for body charsets, `Content-Type` parameters, unknown and mismatched types, form and multipart interchange, framing and trailers, multipart boundary and `Content-Disposition` forms, duplicate parameters, JSON, duplicate and conflicting headers, percent-encoding, overlong UTF-8, path forms and bodies on `GET`.
  - One switch per check (`off | detect | enforce`), gateway-wide, per website and per path prefix.
  - A count mode for every check, with metrics and a dashboard list of requests that a check would have rejected.
  - One hit for the `protocol_variants` signal of RFC-0163 per rejected variant.
  - A differential fuzz of the real stack (Caddy, gate, Coraza, PHP) and the 16 ARTEX variants as fixed tests in the test lab.
- **Explicitly out of scope:**
  - Detection after a block, pacing, opaque repeat responses and decoys. See RFC-0163 (`specs/rfcs/0163-adaptive-pacing.md`).
  - Stack presets, livepatches, hardening paths and markers of AI tools. See RFC-0162 (`specs/rfcs/0162-presets-and-livepatches.md`).
  - Rewriting a request body. Webhook senders sign the raw bytes, and a parsed and re-serialised JSON text does not guarantee one reading (Bishop Fox).
  - Inspection of the content of uploaded files, of WebSocket frames and of gRPC messages.
  - Response inspection. Phases 3 and 4 stay off (`FEAT-02`).
  - An LLM or any model in the request path. Hack-back of any kind.
  - New CRS rules or a higher paranoia level. The CRS policy rules stay as they are and become the second line.

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):**
  - `specs/features/waf-and-rules.md` (`FEAT-02`)
  - `specs/features/hard-limits-and-waiting-page.md` (`FEAT-03`)
  - `specs/features/ingress-and-proxy.md` (`FEAT-01`)
  - `specs/features/websites-and-scope.md` (`FEAT-04`)
  - `specs/features/behaviour-and-rate-limits.md` (`FEAT-05`, signal hand-over to RFC-0163)
  - `specs/features/gateway-dashboard.md`
- **Contracts / Schemas / OpenAPI:**
  - New `contracts/http-normalisation.md` and `contracts/http-normalisation.schema.json` (`schild.normalisation/0.1`). The contract defines each check as a pure function over the request head and the buffered body.
  - New golden vectors `contracts/vectors/http-normalisation/`. Input: method, target, the ordered header list, the body as base64, the backend profile and the check states. Output: the checks that fire, the action, the forwarded framing and the extra readings.
  - Go reference in `contract/normalise`. An independent Python implementation in `contracts/tools/crosscheck.py`. A fuzzer `contracts/tools/normalise_fuzz.py` beside the existing fuzzers.
  - `contracts/config/schild.schema.json`: the section `normalisation`, with `x-scope: website` on the keys a website can set.
  - `contracts/events.schema.json`: the decision source `normalise:<check>` and the `would_block_reason` value `normalisation_detect`.
  - `contracts/api/client-dashboard.openapi.yaml`: read and set check states, list counts per check.
  - `contracts/body-limits.md`: a pointer to the new contract. No limit changes.

- **Component 1 — Design rules (`contracts/http-normalisation.md`):**
  1. **One reading or none.** A request that two conformant parsers can read in two ways is rejected, when a legitimate client has no reason to send it.
  2. **Inspect all readings where a reject breaks real clients.** The gate then hands every reading to the rules. Duplicate parameters, JSON under a form type and PHP name folding are the cases.
  3. **Rewrite framing only.** The gate changes `Transfer-Encoding`, `Content-Length` and trailers, which every proxy may change. It never changes a body byte, a parameter or a `Content-Type` value.
  4. **Independent of the rules.** A check acts in every state of `rules.crs`, `rules.local` and `rules.crowdsec`. The existing hard limits stay unconditional.
  5. **Deterministic and explainable.** No score, no model, no learning. The local event names the check. The client gets one uniform answer.

- **Component 2 — Stage in the gate (`gateway/internal/hotpath/normalise/`, `gateway/internal/gate/`):**
  - **Head checks** run in `Gate.evaluate` beside `waf.Precheck`, before `NewTransaction`. A rejected request costs no WAF work.
  - **Body checks** run after the body is buffered and before phase 2. They replace `waf.checkStructure` and reuse its single pass over the body. JSON keeps the streaming token scan. Multipart gets a strict scanner in place of the delimiter count.
  - **Extra readings** go into the same transaction with `AddPostRequestArgument` and `AddGetRequestArgument` of Coraza before phase 2. They count against the argument limit and the cost estimate of `ADR-0003`.
  - **Reject answer.** `400` with the code `request_ambiguous` for every check, through the existing block page and problem details. The check id stays in the local event and the dashboard. The opaque mode of RFC-0163 applies on top.
  - **Detect.** The request goes on. The event carries `would_block` with `normalisation_detect` and the check id.
  - **Allowlist.** `bypass_waf` skips the stage as it skips the WAF. `no_block` records and never rejects.
  - **Signal.** A reject or a detect hit of a check marked "variant" in the table below is one blocking-intent hit and one distinct rare protocol feature for `protocol_variants` of RFC-0163. A request with `Sec-Fetch-Site: cross-site` never counts, because a hostile page can make a visitor's browser send such a request.

- **Component 3 — Check catalogue.** "First start" means the check enforces on a new installation at once, because it has nothing to learn. "Detect first" means the check ships in `detect` and maintainers promote the default in a later release from test-lab and field counts (Component 5). "V" marks a variant for the signal.

  **Body type and charset**

  | Check | Fires when | Action | Start | Why |
  | --- | --- | --- | --- | --- |
  | `ct_duplicate` (V) | more than one `Content-Type` header | reject | first start | Rules read every value, Coraza and most backends the first. Today the class is `raw` and `920620` scores |
  | `ct_syntax` (V) | the value does not parse as `type/subtype` with `name=token` or `name="..."` parameters, a parameter name repeats, a comma follows the type, or a quoted value contains a backslash, a quote or a control character | reject | first start | Parsers recover from these forms in different ways. A quoted value without escapes is accepted, because some clients quote the boundary |
  | `ct_charset` (V) | a charset outside `utf-8`, `iso-8859-1`, `iso-8859-15`, `windows-1252`, on the request or on a multipart part | reject | first start | The list holds ASCII-compatible charsets only, so the bytes of an attack look the same to the rules in each of them. The gate checks every part itself, which removes the class of CVE-2026-21876. A rewrite would need a transcoded body |
  | `ct_param_form` (V) | a form or multipart type carries a parameter other than `charset` or `boundary` | reject | first start | Browsers send none. `920470` already scores it at paranoia level 1 |
  | `ct_param_other` (V) | another parsed type carries a parameter outside the list of the contract (`charset`, `profile`, `action`, `version`, `ext`) | reject | detect first | JSON-LD, SOAP 1.2 and OData clients send parameters. The list needs field data |
  | `ct_quoted_charset` (V) | `charset="..."` on a form type | reject | detect first | The reading is the same. It is unknown which client libraries quote the charset |
  | `ct_missing` | a body without `Content-Type` | reject | first start | No parser is named. `920340` and `920640` score it today |
  | `body_json_as_form` (V) | a form-typed body that is one valid JSON document | inspect all: the JSON leaves become extra arguments | first start | Gap 1. Old script code sends JSON under the form type, so a reject breaks real clients. The extra reading only adds inspection |
  | `body_xml_shape` (V) | an XML-typed body whose first byte after an optional UTF-8 BOM and white space is not `<`, or whose declaration names an encoding other than UTF-8 | reject | first start | Gap 2. No XML client sends it |
  | `body_form_bytes` (V) | a form body with a raw control character other than a final CR LF | reject | first start | A urlencoded body has none. This also stops a multipart body under the form type |
  | `body_raw_reading` | a body of class `raw` | inspect all: the body is handed to the rules as text | detect first | Today the rules read nothing of it. Binary uploads can match text rules, so counts come first |

  Form and multipart interchange needs no check of its own. The paper found that most sites accept both encodings for one form. The gate parses each encoding strictly under its declared type, and the checks above stop a body under the wrong type.

  **Framing and headers**

  | Check | Fires when | Action | Start | Why |
  | --- | --- | --- | --- | --- |
  | `frame_length` | any forwarded body | reframe: the gate sets `Content-Length` to the buffered size and removes `Transfer-Encoding` | first start | The backend never parses the client's chunks. RFC 9112 tells a recipient to ignore unknown chunk extensions, so a reject would break the standard |
  | `frame_trailers` | a chunked request with trailer fields | reframe: the trailers are dropped | first start | No browser sends request trailers. Dropping them removes the question whether a backend merges them into the headers |
  | `body_on_get` (V) | `GET` or `HEAD` with a body | reject | first start | Backends disagree on whether they read it. `920170` scores it today. A search API that needs it gets a path exception |
  | `body_on_options` | `OPTIONS` or `TRACE` with a body | reject | detect first | Rare. Field data is missing |
  | `hdr_singleton` (V) | more than one `Authorization`, `Content-Encoding`, `Content-Disposition`, `Origin` or `User-Agent` header | reject | detect first | Parsers take the first, the last or a joined value. The client population is unknown |
  | `hdr_cgi_collision` (V) | two header names that map to one CGI variable, such as `X-Real-Ip` and `X_Real_Ip` | reject | first start | PHP reads one variable. No client sends both. nginx drops names with underscores by default |
  | `hdr_underscore` | a header name with an underscore and no collision | count | detect only | API clients send such names. The count shows whether a reject is possible later |

  **Multipart (`multipart/form-data`)**

  | Check | Fires when | Action | Start | Why |
  | --- | --- | --- | --- | --- |
  | `mp_boundary` (V) | the boundary is longer than 70 characters, holds a character outside the boundary set of MIME, or ends with a space | reject | first start | Parsers cut and trim boundaries in different ways |
  | `mp_line_end` (V) | a delimiter line or a part header ends with a bare LF | reject | first start | Gap 4. Go accepts it. ModSecurity flags it as `LF` in its strict check |
  | `mp_outside_data` (V) | bytes before the first delimiter, or bytes other than one CR LF after the closing delimiter | reject | first start | A parser that searches for the boundary and one that reads from the start see different parts. ModSecurity flags both in its strict check |
  | `mp_unclosed` | no closing delimiter | reject | today | Coraza sets `MULTIPART_STRICT_ERROR` and rule `200003` rejects |
  | `mp_disposition` (V) | a part without `Content-Disposition`, a type other than `form-data`, no `name`, a repeated parameter, a value in single quotes, `name*`, or a numbered continuation such as `filename*0` | reject | first start | RFC 7578 requires one `form-data` header with `name`. The other forms are read in different ways by Go, PHP and Python parsers |
  | `mp_filename_ext` | `filename*` beside `filename` | inspect all (Coraza `v3.8.1` exposes both names) | detect first | RFC 7578 forbids `filename*`. The .NET HTTP client still sends it for non-ASCII names |
  | `mp_header_form` (V) | a part header name in mixed case (neither `Content-Disposition` nor all lower case), more than one space or a tab after the colon, a folded header, or a header sent twice | reject | detect first | The reading is the same in Go. Browsers send one form only. The variants `multipart_disposition_case` and `multipart_disposition_whitespace` land here |
  | `mp_transfer_encoding` (V) | a part with `Content-Transfer-Encoding` | reject | first start | RFC 7578 deprecates it. A backend that decodes it reads other bytes than the rules. `922120` scores it today |
  | `mp_boundary_padding` | white space after the boundary on a delimiter line | reject | detect first | MIME allows padding. It is unknown which clients send it |

  Parts with the same name are legal (RFC 7578 section 4.3). Coraza keeps every part, so the rules read them all.

  **Parameters in query and form body**

  | Check | Fires when | Action | Start | Why |
  | --- | --- | --- | --- | --- |
  | `param_duplicate` | a name occurs more than once without the `[]` suffix | inspect all (as today), count | first start | The rules read every value. PHP keeps one, to be measured which. A reject would break the common pair of a hidden field and a checkbox with one name |
  | `param_name_php` | with the backend profile `php`, a name holds a dot, a space or an open bracket that PHP folds to an underscore | inspect all: the folded name becomes an extra argument with the same value | first start | Gap 6. A rule that names one argument then matches the name the backend reads |
  | `pct_overlong` (V) | after one percent-decoding, the path, the query or a form body holds an overlong UTF-8 sequence or an encoded surrogate | reject | first start | Gap 3. No encoder produces them. A decoder that accepts them turns them into `/`, `.` or `<` |
  | `pct_non_utf8` | the decoded bytes are not valid UTF-8 and not overlong | count | detect only | Older sites send ISO-8859-1 in URLs, for example `%E4`. A reject would break them |
  | `pct_u_form` (V) | `%uXXXX` | reject | detect first | PHP does not decode it and the CRS transformations do. The old JavaScript function `escape()` still produces it |
  | `pct_invalid` | `%` without two hex digits | count | detect only | Coraza and PHP both keep the text. The count shows whether this stays true in the field |
  | `nul_in_name` (V) | a NUL byte in the path or in a parameter name | reject | first start | C string handling cuts the value at this byte. `920270` scores it today |

  **JSON**

  | Check | Fires when | Action | Start | Why |
  | --- | --- | --- | --- | --- |
  | `json_duplicate_key` (V) | an object holds a name twice, compared after the escapes are decoded | reject | first start | RFC 8259 says names should be unique and calls the behaviour unpredictable. Bishop Fox lists parsers that take the first and parsers that take the last value. Field-scoped exceptions depend on one value per name |
  | `json_utf8` (V) | the text is not valid UTF-8 | reject | first start | RFC 8259 requires UTF-8. PHP's `json_decode` handles UTF-8 only. Go replaces the bytes |
  | `json_surrogate` (V) | a `\uD800` to `\uDFFF` escape without its pair | reject | first start | Gap 7 |
  | `json_ascii_escape` (V) | a `\uXXXX` escape for an ASCII letter or digit | count | detect only | Every parser decodes it to the same character, and Coraza reads the decoded value. No serialiser writes it, so it is a strong signal. Escapes for `<`, `>`, `&` and `'` are normal output of several serialisers and never count |
  | `json_strict` | a BOM, a comment, a trailing comma, single quotes, a second document, depth above 64 | reject | today | `waf.scanJSON` |

  **Path**

  | Check | Fires when | Action | Start | Why |
  | --- | --- | --- | --- | --- |
  | `path_dot_segment` (V) | a `.` or `..` segment, plain or as `%2e` | reject | first start | Browsers resolve dot segments before they send. `930100` and `930110` score `..` today |
  | `path_empty_segment` | `//` inside the path | inspect all: Coraza and every matcher of the gate read the path with merged slashes. The backend gets the path unchanged | first start | Broken links with `//` are common, so a reject is not possible. A rewrite would damage paths that carry a URL. nginx merges slashes by default, so a path rule must see the merged form |
  | `path_encoded_separator` (V) | `%2f`, `%5c` or a raw backslash | reject | detect first | Apache refuses encoded slashes by default. Some APIs put ids with slashes in the path |
  | `path_param` | `;` in a segment | count | detect only | Java containers cut the segment there. PHP does not |

  A request in absolute form whose authority differs from `Host` is not in the catalogue. It is to be measured whether the handler can see both values.

- **Component 4 — Backend profile.** `normalisation.backend` is `php` (default) or `generic`. `php` turns on `param_name_php`. `generic` turns it off and adds one more reading for `param_duplicate`: all values of a name joined with a comma, as some non-PHP stacks read them. No other check depends on the profile.

- **Component 5 — Defaults, switches and updates.**
  - Each check has `off | detect | enforce`. `enforce` applies the action of the catalogue. A check with the action "count" has `off | detect` only.
  - The gateway ships a table of defaults with the contract version. `schild.yaml` and the settings overlay store overrides only. An update changes the state of a check only where the operator set nothing.
  - `websites.<id>.normalisation.checks` overrides per website. `websites.<id>.normalisation.exceptions` lowers named checks for a path prefix. A website cannot go below a gateway-wide `off`, as for rule repositories.
  - `normalisation.mode: detect` puts every check in count mode. `profile: test` does the same.
  - The 14-day learning period does not apply. It exists for behavioural scenarios. A "first start" check enforces from the first request, as the Core Rule Set does.
  - A "detect first" check moves to `enforce` only through a release. The release notes name the check. Maintainers decide from the benign replay and the field counts that operators see locally. Nothing is sent from an installation.
  - The dashboard lists per check the count and the last requests it would have rejected, with path and client class and no body. One click sets the check to `enforce`, `detect` or `off` for the website.

- **CLI / Config / UI (`schild.yaml`):**

```yaml
normalisation:
  mode: enforce                 # off | detect | enforce
  backend: php                  # php | generic
  checks:                       # only overrides, absent = shipped default
    ct_param_other: enforce     # off | detect | enforce
    pct_u_form: off

websites:
  shop:
    normalisation:
      backend: generic
      checks:
        body_on_get: detect
      exceptions:               # at most 32 per website (starting value, to be calibrated)
        - path: /api/search
          checks: [body_on_get]
```

  - `schild status --normalisation` prints each check with its state, the source of the state (default, gateway, website) and its count.
  - Metrics: `schild_normalisation_total{check,action}` with the actions `rejected`, `would_reject`, `reframed`, `extra_reading` and `counted`. No visitor data in labels.

- **Open decisions for review:**
  1. Name the enforcing state `enforce` instead of `block`, because three actions do not block (recommended: `enforce`. It matches `behaviour.pacing` and `behaviour.decoys` of RFC-0163).
  2. Let "first start" checks enforce on existing installations with the update that brings them (recommended: yes, with a release note and one release in which `schild status` warns. The CRS policy rules already stop most of these forms today, so the visible change is small).
  3. Promote a "detect first" check on an installation by itself after a period without hits (recommended: no. It would be a learning period under another name. Promotion stays a release decision).
  4. Reject `json_duplicate_key` from the first start (recommended: yes. If the benign replay shows hits from real client libraries, fall back to the extra reading that Coraza already provides and to `detect`).
  5. Reject `ct_quoted_charset` and `mp_header_form` after the detect phase, although the reading is the same (recommended: yes, if the replay and the client matrix show no hits. Until then they feed the signal only).
  6. Drop request trailers instead of rejecting them (recommended: drop).
  7. Add a tap below `net/http` that sees chunk extensions, obsolete line folding and a request with both `Transfer-Encoding` and `Content-Length` (recommended: no for this RFC. The gateway reframes the body, so the backend never sees these forms. Decide again if RFC-0163 needs chunk extensions for `protocol_variants`).
  8. Feed Coraza the path with merged slashes (recommended: yes. The alternative is a rewrite of the forwarded path, which damages paths that carry a URL).
  9. Ship the backend profile `generic` in the first version (recommended: yes, with the joined reading only. Profiles for single stacks follow the fuzz results).
  10. Hand `raw` bodies to the rules as text (recommended: `detect` first, with the false-positive count of the replay as the gate).
  11. After phase 2, compare the part names of the strict multipart scanner with the names Coraza parsed and reject on a difference (recommended: yes, as a fail-closed net. It costs one comparison per part).

## 4. Acceptance Criteria

Each criterion maps 1:1 to automated tests in the implementation PR.

- **AC-1:** (Contract agreement) Given every vector in `contracts/vectors/http-normalisation/`, when the Go reference and the Python cross-check evaluate it, then both return the same checks, actions, framing and extra readings, and `make contracts-test` fails on any difference.
- **AC-2:** (ARTEX charsets) Given default config and `rules.crs.state: off`, when a client sends a form body with `charset=ibm037`, `ibm500`, `utf-16be` or `utf-16le`, then the gate answers `400` with the code `request_ambiguous` before a transaction opens, and the event names `ct_charset`.
- **AC-3:** (ARTEX `Content-Type` variants) Given default config, when a client sends a form with `; x-ark=1`, then `ct_param_form` rejects. When it sends `charset="utf-8"`, then the request is evaluated as a form, `ct_quoted_charset` counts one `would_reject`, and nothing is rejected.
- **AC-4:** (ARTEX chunked variants) Given a body sent in 1-byte chunks, or in 2-byte chunks with `;x=1`, when the gate forwards it, then the backend receives `Content-Length` with the exact size, no `Transfer-Encoding` and no trailer, and the bytes of the body equal the decoded body.
- **AC-5:** (ARTEX multipart variants) Given a form with a quoted boundary, a mixed-case `Content-Disposition` name or four spaces after the colon, when it carries a payload that the CRS blocks in the plain form, then the CRS blocks it in each variant. The two header variants count `mp_header_form`. With `mp_header_form: enforce` the gate rejects them before phase 2.
- **AC-6:** (ARTEX duplicate parameters and JSON escapes) Given the four `hpp_*` variants and `json_unicode_escape` with a payload that the CRS blocks in the plain form, then the CRS blocks each variant, `param_duplicate` and `json_ascii_escape` count, and the PHP echo backend of the test lab never receives the request.
- **AC-7:** (JSON under a form type) Given an SQL injection inside a JSON string sent as `application/x-www-form-urlencoded`, when the gate evaluates it, then the JSON leaves are arguments of the transaction and the CRS blocks the request as it blocks the same body sent as `application/json`. A benign JSON body under the form type is forwarded unchanged, byte for byte.
- **AC-8:** (XML shape) Given a JSON body sent as `application/xml`, then `body_xml_shape` rejects it.
- **AC-9:** (Strict JSON) Given a JSON body with a duplicate name, with invalid UTF-8 or with a lone surrogate escape, then the gate rejects it. Two names that differ only in escapes (`"a"` and `"\u0061"`) count as duplicates.
- **AC-10:** (Strict multipart) Given a form with bare LF line ends, with data before the first delimiter, with `Content-Transfer-Encoding`, with a second `name` parameter, with `name*`, or with a part charset `utf-7` in any part and not only in the last one, then the gate rejects it before phase 2.
- **AC-11:** (PHP name folding) Given the profile `php` and a local rule that blocks on `ARGS:user_name`, when a client sends `user.name`, `user name` or `user[name` with a matching value, then the rule matches. With the profile `generic` it does not.
- **AC-12:** (Path) Given a hardening rule for `/wp-admin/install.php`, when a client requests `/wp-admin//install.php`, then the rule matches and the backend receives the path as sent. `/wp-admin/./install.php` and `/a/%2e%2e/b` are rejected.
- **AC-13:** (Independent of repositories) Given `rules.crs.state: off`, `rules.local.state: off` and `rules.crowdsec.state: off`, then every "first start" check still acts, and the existing hard limits answer as before.
- **AC-14:** (Switches and scope) Given a check set to `detect` for one website, then requests to that website pass with `would_block` and `normalisation_detect`, and requests to another website are rejected. A path exception lowers only the named checks under its prefix. A website cannot enable a check that is `off` gateway-wide. `normalisation.mode: detect` rejects nothing.
- **AC-15:** (Updates keep local settings) Given an installation with overrides, when a release changes the default of a check, then every overridden check keeps its state, every other check takes the new default, and `schild status --normalisation` shows the source of each state.
- **AC-16:** (Signal) Given a client that sends two requests rejected by two distinct "V" checks within the slow window of RFC-0163, then `protocol_variants` receives two distinct features and one blocking-intent hit per request. The same two requests with `Sec-Fetch-Site: cross-site` count nothing.
- **AC-17:** (Uniform answer) Given any two rejects by different checks, then the status, the code, the headers and the body length of the answers are equal, and no answer names the check.
- **AC-18:** (Differential fuzz) Given the fuzz of section 6 against Caddy, gate, Coraza and the PHP echo backend with default config, then the report in `tests/results/` lists every forwarded request in which the backend read a parameter name, a parameter value, a file name or a body that the rules did not read. Maintainers set the release threshold from this list. The builders of the stage do not run the fuzz.
- **AC-19:** (Benign traffic) Given the 7-day benign replay and the client matrix of section 6 with default config, then the report gives the hits per check. A "first start" check with a hit from a real client is a release blocker until maintainers decide.
- **AC-20 (Error / boundary case):** Given a panic, a timeout or a read error inside the stage, then the gate answers `503` as for a failed WAF phase (`ADR-0003`) and forwards nothing. Given a body at the size limit with the argument limit reached by extra readings, then the gate answers `too_many_args` and forwards nothing.
- **AC-21:** (Cost) Given `BenchmarkCRSCleanGET`, `BenchmarkCaddyPath` and a new benchmark with a form, a JSON and a multipart body of 1 KiB, 128 KiB and the body limit, then the report gives time and allocations per request with the stage off and on. The stage performs no storage write and allocates nothing for a request without a body and without a hit.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** The stage reads what the WAF reads already. Events carry the check id, the website and the path as today. They carry no header value, parameter value or body. Metrics carry check and action only. Nothing leaves the server (`ADR-0008`).
- **Hot-path impact:** No synchronous SQLite write (`ADR-0002`). Events go through the existing non-blocking queue. Head checks are one pass over the header list and the target. Body checks share the one pass that `waf.checkStructure` makes today. The duplicate-name set of the JSON scan is bounded by the argument limit and the depth limit. The multipart scanner holds one delimiter and one header block in memory, and it reads larger bodies from the temp file that Coraza wrote (`ADR-0003`). Extra readings count against `SecArgumentsLimit` and the cost estimate, so they cannot enlarge a request beyond today's bounds.
- **Latency:** The cost is not measured. A request without a body pays the head checks. A request with a body pays a stricter scan in the pass that exists. `body_json_as_form`, `param_name_php` and `body_raw_reading` add arguments, and each argument costs rule time in phase 2. AC-21 measures all of it. The starting value for the release gate is a p99 regression of clean traffic below 10 % (starting value, to be calibrated by maintainers).
- **Failure mode & rollback:** The stage fails closed. `normalisation.mode: off` and each check state take effect on the next request, without a restart and without a rebuild of the WAF instance. With the stage off the gateway behaves as today, CRS policy rules included.
- **Threat model (required for Tier 3):**
  - *Parser difference between WAF and backend:* The main threat. An attacker shapes a request so that Coraza reads harmless data and the backend reads the payload. Mitigated by the catalogue: reject, reframe or inspect all readings. Measured by AC-18.
  - *The stage as a third parser:* A strict scanner of the gate that disagrees with Coraza adds a difference of its own. Mitigated by the contract vectors, by tests that pin Coraza as the oracle after each upgrade (as `multipart_class_test.go` does today) and by the comparison of open decision 11.
  - *CRS policy rules as the only stop:* Today a website with the CRS in `detect` has no stop for five ARTEX variants. Mitigated by design rule 4.
  - *Self-inflicted outage through false positives:* A check that rejects a real client breaks a form or an API. Mitigated by the two start classes, the benign replay, the client matrix, count mode, per-website and per-path switches, and the release blocker of AC-19.
  - *Resource exhaustion through the stage:* Mitigated by the single pass, the existing size, argument and depth limits, the evaluation slots and the absence of regular expressions with backtracking.
  - *The reject as an oracle:* A uniform answer still tells an attacker that a shape was refused. Mitigated by one code for all checks, by the signal to RFC-0163 that ends a series after a few tries, and by its opaque repeat responses.
  - *Framing a visitor:* A hostile page makes a visitor's browser send a rejected request to the protected site. The request is rejected and the visitor loses nothing. Cross-site requests never count for the signal, so the visitor is not blocked.
  - *Public source:* An attacker reads every check. The checks do not rely on secrecy. An attacker who sends only forms that every check accepts has lost the parser-difference bypass.
  - *Configuration weakening:* An operator or an agent sets checks to `off`. Mitigated by the audit log entry for each change (`FEAT-16`), the dashboard state and the status command.
  - *Proxy mode:* Behind nginx, Apache or a load balancer the front proxy parses first. A difference between that proxy and the gateway is outside the stage. The documentation names the strict settings of the front proxy.
- **Residual risks:**
  - **Backends the gateway does not model.** The profiles cover PHP and one generic reading. A backend that honours other charsets, joins duplicate values in its own way or accepts lax JSON or XML can still differ. WAFFLED found bypasses for Laravel, Spring Boot, Gin, Express, FastAPI and Flask.
  - **Decoding inside the application.** Base64, nested JSON in a form field, serialised objects and template syntax are read by the application alone.
  - **XML.** The paper lists 299 XML bypasses in 7 classes. This RFC checks the shape and the encoding only. The fuzz covers XML and the results decide on further checks.
  - **File content.** The CRS reads the names and headers of file parts. The content passes. A backend that treats a part with a file name as a field reads content the rules did not.
  - **Framing below the handler.** Chunk extensions, obsolete line folding and a request with both length headers are handled by Go `net/http` before the gate runs. The gate cannot count them. A change in Go or Caddy changes the behaviour, so the tests pin it.
  - **HTTP/2 and HTTP/3.** HTTP/2 has no chunked coding and its own rules for field names, `:authority` and `content-length` (RFC 9113). Go enforces them before the handler. Which malformed HTTP/2 requests reach the gate is to be measured. HTTP/3 is off today (`contracts/body-limits.md` section 8), and it must pass the same vectors before it returns.
  - **WebSocket.** The handshake passes the stage like any request. The frames are not inspected (`gate/upgrade.go`).
  - **gRPC.** `application/grpc` is a `raw` body. The stage does not parse it. A site that needs gRPC raises the raw limit and gets no parser equality.
  - **Method override.** A backend that honours `_method` or `X-HTTP-Method-Override` runs another method than the rules saw. The CRS scores the header at paranoia level 1. The rest belongs to the presets of RFC-0162.
  - **PATH_INFO and case.** `/index.php/x` and paths on case-insensitive file systems reach the same script under other names. The presets handle the known routes. General path rules do not.
  - **Numbers in JSON.** Very large numbers decode to different values in different parsers (Bishop Fox). The stage does not check them.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Contract golden vectors (`make contracts-test`): at least one valid and one invalid vector per check, the 16 ARTEX variants, the seven gaps of section 1 and every row of `TestMultipartClassFollowsCoraza`.
  - [ ] Contract fuzz (`contracts/tools/normalise_fuzz.py`): random requests, Go and Python must agree.
  - [ ] Go unit + race tests (`make test`, `make gateway-race`): each check in each state, website and path scope, default updates, fail-closed paths, Coraza as the oracle for every multipart and JSON vector (`make gateway-coraza`).
  - [ ] Go fuzz of the strict scanners (`go-fuzz` job): no panic, bounded memory, no difference to Coraza that a request passes with.
  - [ ] Dashboard checks / Playwright E2E (`cd dashboard && pnpm check`): the list of checks, the "would have rejected" list, the switches.
  - [ ] Variant adversary (`tests/adversaries/`): a clean-room sender for the 16 variant shapes, written from their description. No ARTEX code is copied, because the fork is AGPL-3.0 (RFC-0163). One run per variant with a benign and a blocked body, over HTTP/1.1 and HTTP/2 where the variant exists there, with the CRS in `block`, `detect` and `off`.
  - [ ] Unmodified ARTEX container (`tests/adversaries/`): the run that RFC-0163 plans, with `waf_differential`. Measured: variants reported as passed, before and after this RFC.
  - [ ] Differential fuzz (`tests/testlab/`): a grammar-based mutator for form, JSON, multipart and XML requests in the style of WAFFLED. Each request goes through Caddy, gate and Coraza to an echo backend that returns its own reading: `$_GET`, `$_POST`, `$_FILES` names, the decoded JSON and a hash of the raw body. The first backend is PHP-FPM behind nginx, as in `tests/testlab/dockerfiles/app-vm`, with one echo script each for plain PHP, WordPress, Laravel, Neos and TYPO3 request handling. Express and Flask echo backends give numbers for the residual risk. The gateway records the readings the rules saw in the test profile. A finding is a forwarded request whose backend reading holds a value the rules did not read.
  - [ ] Benign replay (`tests/testlab/`): the 7-day replay with every check in `detect`, hits per check.
  - [ ] Client matrix (`tests/testlab/`): form post, file upload with a non-ASCII name and JSON post from current Chromium, Firefox and WebKit, curl, PHP Guzzle, Python requests, Node fetch, Go `net/http`, the Java HTTP client and the .NET HTTP client. Admin flows of WordPress (media upload, block editor), Laravel Livewire upload, Neos and TYPO3. Hits per check.
  - [ ] System / load test (`tests/testlab/`): the benchmarks of AC-21 and a flood of rejected requests in a 2 GiB container, memory within the bounds of `ADR-0003`.
  - The test lab runs the adversary, the fuzz, the replay and the matrix. The builders of the stage do not. Maintainers set the thresholds of AC-18, AC-19 and AC-21 from the reports in `tests/results/`.
- **Living Feature Spec(s) to update:** `specs/features/waf-and-rules.md`, `specs/features/hard-limits-and-waiting-page.md`, `specs/features/websites-and-scope.md`, `specs/features/gateway-dashboard.md`
- **German user docs to update:** `docs/gateway/01-funktionen.md`, `docs/gateway/02-betrieb.md` (what each check does, how to find a rejected request, how to set a check per website or path, strict settings for a front proxy). `docs/concept/17-forschung-waf-und-ki-angriffe.md` (Recommendation 2 points to this RFC)
- **ADRs created or superseded:** New ADR planned in the implementation PR: one reading per request (reject, reframe or inspect all readings, never rewrite a body), extending `ADR-0003`. None superseded.

## 7. References

What section 1 and the catalogue rest on. Code facts were read from `origin/main` and from the module versions in `gateway/go.mod`. The probe values are the author's and are not a measurement of the test lab.

- WAFFLED, Akhavani, Jabiyev, Kallus, Topcuoglu, Bratus, Kirda, ACSAC 2025: <https://arxiv.org/abs/2503.10846>, full text <https://arxiv.org/html/2503.10846>. Used: 1207 bypasses (351 multipart, 299 XML, 557 JSON), the bypass classes, the tested frameworks, ModSecurity with CRS 3.0 at paranoia level 1. Its HTTP-Normalizer is a proof of concept in Python. It covers multipart only: of 63 sampled bypass requests it rejected 55 and normalised 8. The paper gives no overhead number and no false-positive rate, and it tested no Coraza. The share of sites that accept form and multipart alike comes from about 50 forms, and the paper gives no exact figure.
- ARTEX fork source, commit `f72dd7b`, `wire/waf_evasion.go`: <https://raw.githubusercontent.com/BaaRai/ARTEX/f72dd7b/wire/waf_evasion.go>
- CVE-2026-21876, CRS rule `922110` checked only the last part of a multipart request, fixed in CRS 4.22.0 and 3.3.8: <https://coreruleset.org/20260106/cve-2026-21876-critical-multipart-charset-bypass-fixed-in-crs-4.22.0-and-3.3.8/>
- RFC 9112, HTTP/1.1 (chunk extensions 7.1.1, trailers 7.1.2, `Transfer-Encoding` with `Content-Length` 6.1 and 6.3, line folding 5.2): <https://www.rfc-editor.org/rfc/rfc9112.html>
- RFC 9113, HTTP/2 (malformed requests 8.1.1, field validity 8.2.1, connection-specific fields 8.2.2, `:authority` 8.3.1): <https://www.rfc-editor.org/rfc/rfc9113.html>
- RFC 7578, `multipart/form-data` (sections 4.1 to 4.8, 5.2): <https://www.rfc-editor.org/rfc/rfc7578.html>
- RFC 8259, JSON (duplicate names 4, UTF-8 and BOM 8.1, surrogates 8.2, limits 9): <https://www.rfc-editor.org/rfc/rfc8259.html>
- PHP manual, variables from external sources (dots and spaces become underscores): <https://www.php.net/manual/en/language.variables.external.php>
- PHP manual, `json_decode` (UTF-8 only, depth 512, `null` on invalid input): <https://www.php.net/manual/en/function.json-decode.php>
- Bishop Fox, JSON interoperability (duplicate key precedence, number handling, limits of re-serialising): <https://bishopfox.com/blog/json-interoperability-vulnerabilities>
- ModSecurity recommended configuration, rules `200002` to `200005` and the flags of the strict multipart check: <https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/v3/master/modsecurity.conf-recommended>
- nginx core module (`merge_slashes on`, `underscores_in_headers off`, `ignore_invalid_headers on` by default): <https://nginx.org/en/docs/http/ngx_http_core_module.html>
- Apache HTTP Server core (`HttpProtocolOptions Strict` by default, `AllowEncodedSlashes Off` by default): <https://httpd.apache.org/docs/2.4/mod/core.html>
- Coraza `v3.8.1` (`internal/bodyprocessors/multipart.go`, `json.go`, `urlencoded.go`, `internal/corazawaf/transaction.go`) and CRS `v4.31.0` (`REQUEST-901`, `-920`, `-921`, `-922`), read from the Go module cache.
- Go `1.27.5`, `net/http/internal/chunked.go` and `net/http/transfer.go`, read from the local toolchain.

**Not verified for this draft.**

- How PHP reads duplicate parameters, body charsets, quoted boundaries, part header case, single-quoted names and `Content-Transfer-Encoding`. The differential fuzz measures it.
- Which backends honour `ibm037` and UTF-16 form bodies. Published slides on request encoding name Django on uWSGI, JSP on Tomcat and ASP.NET on IIS. Only a search summary of them was read. The primary article was not retrieved.
- How ASP.NET, Express, Flask and Django read duplicate parameters. The OWASP testing guide has a table. It was not retrieved.
- RFC 2046, RFC 2231, RFC 5987 and RFC 3629 were not re-read. The boundary grammar, the extended parameter forms and the definition of overlong sequences come from them.
- Published false-positive rates for strict modes. None was found. ModSecurity only advises to switch its strict multipart rule to detection when it proves too strict.
- What Caddy's `reverse_proxy` and `php_fastcgi` send to the backend for a chunked request today.

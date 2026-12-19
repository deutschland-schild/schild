# Contracts v0.6 (stage 1, spec MVP-01; v0.3 for MVP-11, v0.4 for MVP-17, MVP-18, MVP-19 and MVP-21, v0.5 for MVP-22, v0.6 for the rule repositories)

Everything that flows between Schild components, fixed before any component is built: schemas, wire formats, check order and golden vectors. Status: **v0, frozen** ([VERSION](VERSION), [CHANGELOG.md](CHANGELOG.md)) after an adversarial review on 2026-10-26: the wire format, the check order and the vectors are fixed; the items marked OPEN in [DECISIONS.md](DECISIONS.md) are deployment and policy questions for the initiator and do not change v0. Changes after the freeze only through the initiator, with a new version. Where the versions stand: [Version history](#version-history) below.

<details>
<summary>Version history (v0.1 to v0.6, with decisions and links)</summary>

**v0** (frozen after an adversarial review on 2026-10-26, [VERSION](VERSION)): the base contract, unchanged in meaning by every later version; every v0 vector is unchanged.

**v0.1** (2026-10-26) is a backwards-compatible addendum requested by the component teams: lab co-signing protocol with peer-authenticated requests, the public log root as RFC 6962 tree hash, and dashboard API additions ([cosign.md](cosign.md), [CHANGELOG.md](CHANGELOG.md), DECISIONS D22). Nothing in v0 changed meaning; every v0 vector is unchanged.

**v0.2** (D24, initiator): `Relay.kind` in the lab dashboard API (relays and peer labs apart, derived from signed stream subscriptions of configured peers) and lab-d's test lab key `testlab-lab-d-online` in `testkeys/` ([CHANGELOG.md](CHANGELOG.md)).

**v0.3** (D25, MVP-11): server check and agent - host report `schild.host_report/0.1`, signed agent delivery (kind `agent-report`), enrolment, revocation, gateway ack, `host_check` in `schild.yaml` and the hosts/agents operations of the client dashboard API ([host-check.md](host-check.md)).

**v0.4** (D29, MVP-17; D30, MVP-18; D31, MVP-19; D33, MVP-21, all 2026-10-29), an addendum, backwards compatible with v0.3 (every earlier vector is unchanged; the generator appends):

- Behaviour across requests and rate limits, extended by distributed attacks (`behaviour.distributed`, events `schild.distributed.detected.v1` and `.ended.v1`, wave operations): MVP-17 `behaviour` in `schild.yaml` (five fixed scenarios with mode `off` | `observe` | `challenge` | `block` and optional thresholds, preset limits, own rate limits), the local events `schild.behaviour.triggered.v1` and `schild.ratelimit.exceeded.v1`, and the behaviour operations of the client dashboard API. Local only; signals are unchanged.
- MVP-19 (D31): `network.enabled: false` in `schild.yaml` (gateway without labs, relays and keys; network fields rejected), `ingress.caddyfile`, `ingress.storage` and `ingress.unprotected_sites` (schild as ingress with the operator's Caddyfile, exclusive with `upstream` and `listen.proxy`), and `network` (`off` | `connected` | `degraded`) in the client dashboard API.
- MVP-21 (D33): `monitoring` in `schild.yaml` (on by default, three fixed rings in `metrics.db`), the `monitoring` operations of the client dashboard API (now, live stream, series, breakdowns, server snapshot, catalogue, raw buckets; `MetricBucket` is the unit of the MVP-20 export) and the Go package `contract/monitoring`; an agent API on its own loopback listener, read only except the CrowdSec Hub switch (D39 amendment) and single blocks (D42) (`agent_api` in `schild.yaml`, [api/gateway-agent.openapi.yaml](api/gateway-agent.openapi.yaml), served by the gateway itself since D61, `contract/agentapi`).
- Addendum of 2026-10-28: `waf.max_concurrent_evals` and `waf.queue_wait_ms`, behaviour reason `learning`. Addendum of 2026-10-29 (MVP-22 `MVP-21 addendum`): breakdowns by referrer, browser, OS, device, bot category and rule, counters `page_views` and `detections`.

**v0.5** (D35, MVP-22, backwards compatible): the request ring without IP addresses (`monitoring.requests`), bots (`bots`, [bot-catalogue.schema.json](bot-catalogue.schema.json), matching and verification in `contract/bots`), geo enrichment with the operator's own IPinfo or MaxMind key (`geo.provider`, field mapping in `contract/geo`), the `requests` operations of the client dashboard and agent APIs (`contract/requests`), and result vectors (`bot-match`, `geo-map`) that compare the classifier output of Go and Python.

**v0.6** (2026-11-06, D72 and D73, not backwards compatible with v0.5 for the gateway): rule repositories with own status and effect per rule (`rules` in `schild.yaml`, [rule-effect.schema.json](rule-effect.schema.json)), and the first gateway version without labs features — no signals, bundles, withdrawals or relays; the lab and relay contracts do not change. Later changes within v0.6 (D75 to D115) are not backwards compatible in part for API clients and the group ([CHANGELOG.md](CHANGELOG.md)).

</details>

Full version entries: [CHANGELOG.md](CHANGELOG.md). Decisions: [DECISIONS.md](DECISIONS.md).

## Purpose and layout

The contracts are the fixed interface between all Schild components: the envelope format (DSSE + Ed25519), the signal, feedback, ack and submission messages, the lab and relay protocols (checkpoints, streams, bundles, withdrawals, public log), the gateway schemas (`schild.yaml`, `lab.yaml`), the OpenAPI documents, and the golden vectors both implementations must agree on. Everything lives in this folder:

| Path | Content |
| --- | --- |
| `*.schema.json` | JSON Schemas of the contracts (and `common.schema.json` for shared definitions) |
| `*.md` | Contract documents: `envelope.md`, `auth.md`, `signal.md`, `stream.md`, `cosign.md`, `seclang-subset.md`, ... |
| `config/` | `schild.yaml` and `lab.yaml` schemas and examples |
| `api/` | OpenAPI 3.1 documents (`client-dashboard`, `gateway-agent`, `lab-dashboard`, `integration`) and fixtures |
| `vectors/` | Golden vectors: at least 5 valid and 10 invalid per contract (readme: [vectors/README.md](vectors/README.md)) |
| `testkeys/` | TEST ONLY keys, refused by release builds ([testkeys/README.md](testkeys/README.md)) |
| `tools/crosscheck.py` | Independent Python implementation of all checks (the gate's second opinion) |
| `conventions.md` | Repository conventions: ownership, ports, subnets, images, env vars, UI embedding, Makefile hooks |
| `DECISIONS.md` | Every decision of the contracts (E2, E3, E5, E6 details, D1 ...), with the reasons |

The Go library lives outside this folder, in [`../contract/`](../contract/): types, schema validation, DSSE, verifiers, SecLang subset, stream, events, config, auth, transport. `make contracts-sync` copies the schemas from `contracts/` into its embed directory (`contract/schema/files/`) and regenerates the embedded API documents, so the Go binary carries the same schemas this folder publishes.

## Running the gate

```sh
make contracts-test                              # from the repository root: Go and Python agree on every vector
make contracts-sync contracts-vectors contracts-test   # after a schema or a check changed: sync, regenerate, test
```

`make contracts-test` runs the Go reference implementation (`contract` module, tests of `schema`, `testkeys`, `vectors`, and `cmd/contracts-check`) and the independent Python implementation (`contracts/tools/crosscheck.py`) over every golden vector and fails on any difference. Python 3 with `jsonschema` is needed; the Makefile creates `.venv/` in the repository root if it is missing. Output: `contracts/.check/go.json` and `contracts/.check/python.json`.

| Contract | Schema | Docs | Go |
| --- | --- | --- | --- |
| Signed envelope (DSSE + Ed25519) | [envelope.schema.json](envelope.schema.json) | [envelope.md](envelope.md) | `contract/dsse`, `contract/verify` |
| Signal (client -> lab), positive list | [signal.schema.json](signal.schema.json) | [signal.md](signal.md) | `contract/msg`, `contract/verify` |
| Feedback (client -> lab) | [feedback.schema.json](feedback.schema.json) | [signal.md](signal.md) | same |
| Submission body (HTTPS transport) | [submission.schema.json](submission.schema.json) | [auth.md](auth.md) | `contract/transport` |
| Ack with flow control (lab -> client) | [ack.schema.json](ack.schema.json) | [auth.md](auth.md) | `contract/verify` |
| Sender authentication, transport | - | [auth.md](auth.md) | `contract/auth`, `contract/transport` |
| Rule bundle (k-of-n, TUF-like) | [rule-bundle.schema.json](rule-bundle.schema.json) | [stream.md](stream.md), [seclang-subset.md](seclang-subset.md), [seclang-benign-corpus.json](seclang-benign-corpus.json) | `contract/verify`, `contract/seclang` |
| Withdrawal and emergency stop | [withdrawal.schema.json](withdrawal.schema.json) | [stream.md](stream.md) | `contract/verify` |
| Checkpoint (freshness) | [checkpoint.schema.json](checkpoint.schema.json) | [stream.md](stream.md) | `contract/verify`, `contract/stream` |
| Relay stream events (SSE) | [stream.schema.json](stream.schema.json) | [stream.md](stream.md) | `contract/stream` |
| Local events `schild.<thing>.<verb>.v1` (v0.4: `behaviour.triggered`, `ratelimit.exceeded`, `distributed.detected`, `distributed.ended`; v0.5: `dashboard.access_reset`, `would_block_reason`) | [events.schema.json](events.schema.json) | [DECISIONS](DECISIONS.md) D14, D29, D30, D38 | `contract/events` |
| `schild.yaml` (v0.4: `behaviour`, `network`, `ingress.caddyfile`, `monitoring`, `agent_api`, `waf.max_concurrent_evals`, `waf.queue_wait_ms`; v0.5: `monitoring.requests`, `bots`, `geo.provider`, `upstream.site_hosts`, `waiting_page`) | [config/schild.schema.json](config/schild.schema.json) | [config/examples/](config/examples/), [DECISIONS](DECISIONS.md) D29, D31, D33, D35 | `contract/config` |
| Bot catalogue, matching and verification (v0.5) | [bot-catalogue.schema.json](bot-catalogue.schema.json), [bot-match.schema.json](bot-match.schema.json) (vector input) | [DECISIONS](DECISIONS.md) D35, [specs/MVP-22](../tests/specs/MVP-22-requests-and-bots.yaml) | `contract/bots` |
| Geo field mapping (v0.5) | [geo-map.schema.json](geo-map.schema.json) (vector input) | [DECISIONS](DECISIONS.md) D35 | `contract/geo` |
| Websites: derivation, host resolution, status, scoped exceptions (v0.5) | [website-derive.schema.json](website-derive.schema.json), [website-status.schema.json](website-status.schema.json), [website-exception.schema.json](website-exception.schema.json), [website-visitor.schema.json](website-visitor.schema.json) (visitors are people, D36 amendment 2026-10-29) (vector inputs); tag `websites` in [api/client-dashboard.openapi.yaml](api/client-dashboard.openapi.yaml) | [DECISIONS](DECISIONS.md) D36 | `contract/websites`, `contract/monitoring` (Visitor) |
| Waiting page under load: which fail-closed 503 gets it, Retry-After, language, website name, copy (v0.5) | [waiting-page.schema.json](waiting-page.schema.json) (vector input); `waiting_page` in [config/schild.schema.json](config/schild.schema.json) | [waiting-page.md](waiting-page.md), [DECISIONS](DECISIONS.md) D37, [specs/MVP-23](../tests/specs/MVP-23-waiting-room.yaml) | `contract/waitingpage` |
| Storage bounds: when the schild.db size cap runs and what it deletes first, disk budget, incident aggregation, disk_fill_projection (v0.5) | [storage-bounds.schema.json](storage-bounds.schema.json) (vector input) | [storage-bounds.md](storage-bounds.md), [DECISIONS](DECISIONS.md) D38 | `contract/storage` |
| Ingress order rule: no rewrite before schild in the operator's Caddyfile (v0.5, 2026-10-29) | [ingress-order.schema.json](ingress-order.schema.json) (vector input) | [ingress-order.md](ingress-order.md), [DECISIONS](DECISIONS.md) amendments of 2026-10-29 evening | `contract/ingress` |
| Rule repositories (crs, crowdsec, local): status and effect of a rule, its action on a request, the state of a repository, the rule scopes of the agent API (v0.6, D73) | [rule-effect.schema.json](rule-effect.schema.json) (vector input); `rules` in [config/schild.schema.json](config/schild.schema.json) | [DECISIONS](DECISIONS.md) D73 | `contract/rules` |
| Repository crowdsec (CrowdSec Hub): conversion to SecLang, updates and bounds, start precedence (v0.5, D39) | [crowdsec-hub.schema.json](crowdsec-hub.schema.json) (vector input), [crowdsec-set.schema.json](crowdsec-set.schema.json) | [crowdsec-hub.md](crowdsec-hub.md), [DECISIONS](DECISIONS.md) D39, D73, [specs/MVP-26](../tests/specs/MVP-26-crowdsec-hub-rules.yaml) | `contract/crowdsec`, `contract/seclang` (hub profile) |
| Request body limits: admission per client, network and gateway, held bytes, size by class, measured rate, Prometheus names; requests waiting for the backend, open connections, memory pressure (v0.5, D41, D44, D45, D46) | [body-limits.schema.json](body-limits.schema.json) (vector input); `waf.body`, `waf.requests`, `waf.raw_body_limit_bytes` in [config/schild.schema.json](config/schild.schema.json) | [body-limits.md](body-limits.md), [DECISIONS](DECISIONS.md) D41 | `contract/bodylimit` |
| Audit log: the closed list of actions, what an entry records of a change, what is kept and shown (D108, MVP-36, built 2026-11-27) | [audit-entry.schema.json](audit-entry.schema.json), [audit.schema.json](audit.schema.json) (vector input), [audit-actions.json](audit-actions.json); `listAudit` in [api/client-dashboard.openapi.yaml](api/client-dashboard.openapi.yaml) | [audit.md](audit.md), [DECISIONS](DECISIONS.md) D108 | `contract/audit` |
| Website scope: which settings, own IPs, releases and automatic blocks hold for one website, the order of a decision, records of a group (draft, D110, MVP-34; built: the state of a rule repository per website) | [website-scope.schema.json](website-scope.schema.json) (vector input); `x-scope` and `websites` in [config/schild.schema.json](config/schild.schema.json) | [website-scope.md](website-scope.md), [DECISIONS](DECISIONS.md) D110 | `contract/websites` (`SettingOf`, `Value`, `CheckSet`, `Decide`) |
| Rule exceptions: the id of an exception, the grants a gateway stores, how a group shares them (D115) | [rule-exception.schema.json](rule-exception.schema.json) (vector input); `AgentException` in [api/gateway-agent.openapi.yaml](api/gateway-agent.openapi.yaml), `RuleException` in [api/client-dashboard.openapi.yaml](api/client-dashboard.openapi.yaml), `Exception` in [api/integration.openapi.yaml](api/integration.openapi.yaml) | [DECISIONS](DECISIONS.md) D115, [cluster.md](cluster.md) sections 5 and 17 | `contract/agentapi` |
| Access gate: shared password and own networks in front of a website or paths, the decision per request (v0.5, D56, D58) | [access-gate.schema.json](access-gate.schema.json) (vector input); `getAccessProtection`/`setAccessProtection` in [api/client-dashboard.openapi.yaml](api/client-dashboard.openapi.yaml) | [DECISIONS](DECISIONS.md) D56, D58, [specs/MVP-14](../tests/specs/MVP-14-access-lock.yaml) | `contract/access` |
| Crawler policy per website: categories, crawler names, presets, the decision per request (v0.5, D57) | [crawler-policy.schema.json](crawler-policy.schema.json) (vector input); `getCrawlerPolicy`/`setCrawlerPolicy` in [api/client-dashboard.openapi.yaml](api/client-dashboard.openapi.yaml) | [DECISIONS](DECISIONS.md) D57, [specs/MVP-29](../tests/specs/MVP-29-crawler-control.yaml) | `contract/crawlers` |
| Human check: the "Kurze Prüfung" interstitial, proof of work, clearance, Under Attack (v0.6, MVP-12) | [human-check.schema.json](human-check.schema.json) (vector input, written by hand) | [human-check.md](human-check.md), [specs/MVP-12](../tests/specs/MVP-12-human-score.yaml) | `contract/humancheck` |
| Group of gateways: signed records shared from node to node (members, blocks by incident and their lifts, settings, access, logins, erasure, certificates, jobs, routes), admission by the group secret, the mesh calls, counts (D105, D109) | [cluster-record.schema.json](cluster-record.schema.json) (vector input); `cluster` in [config/schild.schema.json](config/schild.schema.json) | [cluster.md](cluster.md), [DECISIONS](DECISIONS.md) D105 | `contract/cluster` |
| Agent block writes: target, caps, limits, observe, lift (v0.5, D42) | [agent-block.schema.json](agent-block.schema.json) (vector input); `blocks` in [api/gateway-agent.openapi.yaml](api/gateway-agent.openapi.yaml) | [DECISIONS](DECISIONS.md) D42 | `contract/agentapi` (`CheckBlock`, `CheckLift`) |
| Re-checked requests count once (v0.5, 2026-10-29) | [request-recheck.schema.json](request-recheck.schema.json) (vector input); `checked_paths` in [events.schema.json](events.schema.json) | [DECISIONS](DECISIONS.md) amendments of 2026-10-29 evening | `contract/monitoring` (`Recheck`) |
| `lab.yaml` | [config/lab.schema.json](config/lab.schema.json) | [config/examples/](config/examples/) | `contract/config` |
| Measurement results | [results.schema.json](results.schema.json) | [conventions.md](conventions.md) section 8 | `contract/results` |
| Lab co-signing, peer request signature (v0.1) | [peer-request.schema.json](peer-request.schema.json) | [cosign.md](cosign.md) | `contract/peerauth` |
| Public log tree, RFC 6962 (v0.1) | [log-tree.schema.json](log-tree.schema.json) | [cosign.md](cosign.md) | `contract/logtree` |
| Host report (v0.3; v0.5 area `logs`, `fix_config`) | [host-report.schema.json](host-report.schema.json) | [host-check.md](host-check.md) | `contract/hostcheck`, `contract/verify` |
| Agent delivery, signed (v0.3) | [agent-report.schema.json](agent-report.schema.json) | [host-check.md](host-check.md) | `contract/verify` |
| Agent enrolment, self-signed (v0.3) | [agent-enrolment.schema.json](agent-enrolment.schema.json) | [host-check.md](host-check.md) | `contract/verify` (`AgentEnrolment`) |
| Gateway ack to agents (v0.3) | [agent-ack.schema.json](agent-ack.schema.json) | [host-check.md](host-check.md) | `contract/verify` |
| Client dashboard API | [api/client-dashboard.openapi.yaml](api/client-dashboard.openapi.yaml) | [specs/MVP-09](../tests/specs/MVP-09-client-dashboard.yaml), [MVP-21](../tests/specs/MVP-21-traffic-and-server-monitoring.yaml) (tag `monitoring`), [MVP-22](../tests/specs/MVP-22-requests-and-bots.yaml) (tag `requests`) | `contract/apispec` (checks), `contract/monitoring` (metric catalogue, rings, dimensions, wire types), `contract/requests` (request ring wire types, visitor key) |
| Gateway agent API (v0.4, MVP-21; v0.5 tag `requests`) | [api/gateway-agent.openapi.yaml](api/gateway-agent.openapi.yaml) | [specs/MVP-21](../tests/specs/MVP-21-traffic-and-server-monitoring.yaml) (agent_api), [DECISIONS](DECISIONS.md) D33, D35 | `contract/apispec`, `contract/agentapi` |
| Integration API for portal backends (v0.6, MVP-35, D107) | [api/integration.openapi.yaml](api/integration.openapi.yaml) | [specs/MVP-35](../tests/specs/MVP-35-integration-api.yaml), [DECISIONS](DECISIONS.md) D107, [docs/gateway/04-integration-api.md](../docs/gateway/04-integration-api.md) | `contract/apispec`, `contract/integration` |
| Lab dashboard API | [api/lab-dashboard.openapi.yaml](api/lab-dashboard.openapi.yaml) | [specs/MVP-10](../tests/specs/MVP-10-lab-dashboard.yaml) | same |

Shared definitions: [common.schema.json](common.schema.json). Decisions: [DECISIONS.md](DECISIONS.md). Repository conventions (ownership, ports, subnets, images, env vars, UI embedding, Makefile hooks): [conventions.md](conventions.md). Vectors and the order of checks: [vectors/README.md](vectors/README.md). Test keys: [testkeys/README.md](testkeys/README.md).

## Using the contracts from a component

```go
import (
    "github.com/deutschland-schild/schild/contract"
    "github.com/deutschland-schild/schild/contract/config"
    "github.com/deutschland-schild/schild/contract/verify"
)

lab, err := config.LoadLab("")                   // $SCHILD_LAB_CONFIG or /etc/schild-lab/lab.yaml
ctx := &verify.Context{Trust: peers, Threshold: 3, Channel: lab.Channel}  // peers: trusted lab keys
ctx.Now, ctx.State = time.Now(), state           // rollback protection
res, err := verify.Signed(contract.KindBundle, raw, ctx)
if err != nil { log(contract.CodeOf(err)) }      // stable error code
bundle := res.Value.(*msg.Bundle)
```

Regenerate vectors after changing a schema or a check: `make contracts-sync contracts-vectors contracts-test`.

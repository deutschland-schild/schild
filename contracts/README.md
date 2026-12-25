# Contracts v0.6

Everything that flows between Schild components — schemas, OpenAPI 3.1 documents, golden test vectors, and cross-language verification rules ([ADR-0001](../specs/adr/0001-contracts-first-dual-crosscheck.md), [VERSION](VERSION)).

Gate: `mise run //contract:test:vectors` (from the repository root) validates every golden vector with the Go reference implementation (`contract/`) and with an independent Python implementation (`tools/crosscheck.py`) and fails on any difference.

| Contract | Schema | Docs & Specs | Go |
| --- | --- | --- | --- |
| Signed envelope (DSSE + Ed25519) | [envelope.schema.json](envelope.schema.json) | [envelope.md](envelope.md), [ADR-0016](../specs/adr/0016-federated-trust-chain-and-untrusted-relays.md) | `contract/dsse`, `contract/verify` |
| Signal (client → lab), positive list | [signal.schema.json](signal.schema.json) | [signal.md](signal.md), [ADR-0008](../specs/adr/0008-operator-boundary-data-minimization.md) | `contract/msg`, `contract/verify` |
| Feedback (client → lab) | [feedback.schema.json](feedback.schema.json) | [signal.md](signal.md) | `contract/msg`, `contract/verify` |
| Submission body (HTTPS transport) | [submission.schema.json](submission.schema.json) | [auth.md](auth.md) | `contract/transport` |
| Ack with flow control (lab → client) | [ack.schema.json](ack.schema.json) | [auth.md](auth.md) | `contract/verify` |
| Sender authentication & transport | — | [auth.md](auth.md) | `contract/auth`, `contract/transport` |
| Rule bundle (k-of-n) | [rule-bundle.schema.json](rule-bundle.schema.json) | [stream.md](stream.md), [seclang-subset.md](seclang-subset.md), [seclang-benign-corpus.json](seclang-benign-corpus.json) | `contract/verify`, `contract/seclang` |
| Withdrawal & emergency stop | [withdrawal.schema.json](withdrawal.schema.json) | [stream.md](stream.md) | `contract/verify` |
| Checkpoint (freshness) | [checkpoint.schema.json](checkpoint.schema.json) | [stream.md](stream.md) | `contract/verify`, `contract/stream` |
| Relay stream events (SSE) | [stream.schema.json](stream.schema.json) | [stream.md](stream.md), [ADR-0016](../specs/adr/0016-federated-trust-chain-and-untrusted-relays.md) | `contract/stream` |
| Local events `schild.<thing>.<verb>.v1` | [events.schema.json](events.schema.json) | [FEAT-05](../specs/features/behaviour-and-rate-limits.md), [FEAT-06](../specs/features/distributed-waves.md) | `contract/events` |
| Settings of the gateway and their scope | [config/settings.schema.json](config/settings.schema.json) | [website-scope.md](website-scope.md), [FEAT-01](../specs/features/ingress-and-proxy.md) | `contract/websites` |
| Bot catalogue, matching & verification | [bot-catalogue.schema.json](bot-catalogue.schema.json), [bot-match.schema.json](bot-match.schema.json) | [FEAT-07](../specs/features/bots-and-crawlers.md) | `contract/bots` |
| Geo field mapping | [geo-map.schema.json](geo-map.schema.json) | [FEAT-07](../specs/features/bots-and-crawlers.md) | `contract/geo` |
| Websites: derivation, host resolution, status, scoped exceptions | [website-derive.schema.json](website-derive.schema.json), [website-status.schema.json](website-status.schema.json), [website-exception.schema.json](website-exception.schema.json), [website-visitor.schema.json](website-visitor.schema.json) | [FEAT-04](../specs/features/websites-and-scope.md) | `contract/websites`, `contract/monitoring` |
| Waiting page under load | [waiting-page.schema.json](waiting-page.schema.json) | [waiting-page.md](waiting-page.md), [FEAT-03](../specs/features/hard-limits-and-waiting-page.md) | `contract/waitingpage` |
| Storage bounds & disk budget | [storage-bounds.schema.json](storage-bounds.schema.json) | [storage-bounds.md](storage-bounds.md), [ADR-0011](../specs/adr/0011-forward-only-migrations-and-disk-budget.md) | `contract/storage` |
| Ingress order rule (no rewrite before `schild`) | [ingress-order.schema.json](ingress-order.schema.json) | [ingress-order.md](ingress-order.md), [ADR-0014](../specs/adr/0014-embedded-caddy-ingress-runtime.md) | `contract/ingress` |
| Rule repositories (`crs`, `crowdsec`, `local`) | [rule-effect.schema.json](rule-effect.schema.json) | [FEAT-02](../specs/features/waf-and-rules.md), [ADR-0004](../specs/adr/0004-unified-rule-repositories.md) | `contract/rules` |
| Repository `crowdsec` (CrowdSec Hub) | [crowdsec-hub.schema.json](crowdsec-hub.schema.json), [crowdsec-set.schema.json](crowdsec-set.schema.json) | [crowdsec-hub.md](crowdsec-hub.md), [FEAT-02](../specs/features/waf-and-rules.md) | `contract/crowdsec`, `contract/seclang` |
| Request body, waiting-request, connection & memory limits | [body-limits.schema.json](body-limits.schema.json) | [body-limits.md](body-limits.md), [ADR-0003](../specs/adr/0003-bounded-waf-and-fail-closed.md) | `contract/bodylimit` |
| Audit log | [audit-entry.schema.json](audit-entry.schema.json), [audit.schema.json](audit.schema.json), [audit-actions.json](audit-actions.json) | [audit.md](audit.md), [FEAT-16](../specs/features/audit-log-and-server-check.md) | `contract/audit` |
| Website scope & precedence | [website-scope.schema.json](website-scope.schema.json) | [website-scope.md](website-scope.md), [FEAT-04](../specs/features/websites-and-scope.md) | `contract/websites` |
| Rule exceptions (content-addressed IDs) | [rule-exception.schema.json](rule-exception.schema.json) | [ADR-0006](../specs/adr/0006-content-addressed-rule-exceptions.md), [cluster.md](cluster.md) | `contract/agentapi` |
| Access gate (shared password & own networks) | [access-gate.schema.json](access-gate.schema.json) | [FEAT-09](../specs/features/access-lock-and-maintenance.md) | `contract/access` |
| Crawler policy per website | [crawler-policy.schema.json](crawler-policy.schema.json) | [FEAT-07](../specs/features/bots-and-crawlers.md) | `contract/crawlers` |
| Human check (PoW interstitial & clearance cookie) | [human-check.schema.json](human-check.schema.json) | [human-check.md](human-check.md), [FEAT-08](../specs/features/browser-check.md), [ADR-0017](../specs/adr/0017-stateless-browser-check-without-third-parties.md) | `contract/humancheck` |
| Storeless P2P cluster records & mesh | [cluster-record.schema.json](cluster-record.schema.json) | [cluster.md](cluster.md), [FEAT-15](../specs/features/cluster.md), [ADR-0010](../specs/adr/0010-storeless-p2p-cluster.md) | `contract/cluster` |
| Agent block writes | [agent-block.schema.json](agent-block.schema.json) | [FEAT-13](../specs/features/agent-api.md) | `contract/agentapi` |
| Re-checked requests count once | [request-recheck.schema.json](request-recheck.schema.json) | [FEAT-11](../specs/features/monitoring-and-request-ring.md) | `contract/monitoring` |
| `lab.yaml` configuration | [config/lab.schema.json](config/lab.schema.json) | [config/examples/](config/examples/), [FEAT-17](../specs/features/federated-network-prototype.md) | `contract/config` |
| Measurement results | [results.schema.json](results.schema.json) | [conventions.md](conventions.md) section 8 | `contract/results` |
| Lab co-signing & RFC 6962 public log tree | [peer-request.schema.json](peer-request.schema.json), [log-tree.schema.json](log-tree.schema.json) | [cosign.md](cosign.md), [ADR-0016](../specs/adr/0016-federated-trust-chain-and-untrusted-relays.md) | `contract/peerauth`, `contract/logtree` |
| Host report & signed agent delivery | [host-report.schema.json](host-report.schema.json), [agent-report.schema.json](agent-report.schema.json), [agent-enrolment.schema.json](agent-enrolment.schema.json), [agent-ack.schema.json](agent-ack.schema.json) | [host-check.md](host-check.md), [FEAT-16](../specs/features/audit-log-and-server-check.md) | `contract/hostcheck`, `contract/verify` |
| Client dashboard API | [api/client-dashboard.openapi.yaml](api/client-dashboard.openapi.yaml) | [FEAT-12](../specs/features/gateway-dashboard.md), [FEAT-11](../specs/features/monitoring-and-request-ring.md) | `contract/apispec`, `contract/monitoring`, `contract/requests` |
| Gateway agent API | [api/gateway-agent.openapi.yaml](api/gateway-agent.openapi.yaml) | [FEAT-13](../specs/features/agent-api.md) | `contract/apispec`, `contract/agentapi` |
| Portal integration API | [api/integration.openapi.yaml](api/integration.openapi.yaml) | [FEAT-14](../specs/features/integration-api.md), [ADR-0009](../specs/adr/0009-single-tenant-gateway-portal-api.md), [docs/gateway/04-integration-api.md](../docs/gateway/04-integration-api.md) | `contract/apispec`, `contract/integration` |
| Lab dashboard API | [api/lab-dashboard.openapi.yaml](api/lab-dashboard.openapi.yaml) | [FEAT-17](../specs/features/federated-network-prototype.md) | `contract/apispec` |

Shared definitions: [common.schema.json](common.schema.json). Architectural decisions: [specs/adr/](../specs/adr/README.md). Repository conventions: [conventions.md](conventions.md). Vectors and check order: [vectors/README.md](vectors/README.md). Test keys: [testkeys/README.md](testkeys/README.md).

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

Regenerate vectors after changing a schema or a check: `mise run //contract:sync && mise run //contract:vectors && mise run //contract:test:vectors`.

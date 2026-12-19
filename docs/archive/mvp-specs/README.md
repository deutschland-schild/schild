# Legacy MVP Specifications (Archived)

This folder holds the 37 YAML specifications (`MVP-01`–`MVP-39`) written during the initial prototype and alpha phase. They are kept read-only so existing `MVP-xx` references in code and tests stay traceable.

All new feature specifications live as English Markdown files in [`specs/`](../../../specs/README.md) and follow the spec-driven PR workflow ([SPEC-0001](../../../specs/0001-spec-driven-workflow.md)).

## Triage Summary (as of `v0.1.0-alpha.16`)

| ID | File | Status | Notes |
| --- | --- | --- | --- |
| MVP-01 | [MVP-01-contracts.yaml](MVP-01-contracts.yaml) | `implemented` | Active in `contracts/` + `contract/` (`make contracts-test`). |
| MVP-02 | [MVP-02-client.yaml](MVP-02-client.yaml) | `implemented` | Shipped as `schild` gateway (`gateway/`). |
| MVP-03 | [MVP-03-lab-core.yaml](MVP-03-lab-core.yaml) | `prototype` | Test lab only (`lab/`). |
| MVP-04 | [MVP-04-relay.yaml](MVP-04-relay.yaml) | `prototype` | Test lab only (`relay/`). |
| MVP-05 | [MVP-05-testlab.yaml](MVP-05-testlab.yaml) | `implemented` | Test harness in `tests/testlab/`. |
| MVP-06 | [MVP-06-traffic.yaml](MVP-06-traffic.yaml) | `implemented` | Traffic generator in `tests/testlab/traffic/`. |
| MVP-07 | [MVP-07-adversaries.yaml](MVP-07-adversaries.yaml) | `implemented` | Adversary suite in `tests/adversaries/`. |
| MVP-08 | [MVP-08-geo-dataset.yaml](MVP-08-geo-dataset.yaml) | `planned` | Not built; alpha ships DB-IP Lite. |
| MVP-09 | [MVP-09-client-dashboard.yaml](MVP-09-client-dashboard.yaml) | `implemented` | Embedded Vue dashboard (`dashboard/apps/client-dashboard`). |
| MVP-10 | [MVP-10-lab-dashboard.yaml](MVP-10-lab-dashboard.yaml) | `prototype` | Test lab only (`dashboard/apps/lab-dashboard`). |
| MVP-11 | [MVP-11-server-check-agent.yaml](MVP-11-server-check-agent.yaml) | `partial` | `schild check` on gateway host shipped; `schild-agent` for app VMs refused in release builds (D60b). |
| MVP-12 | [MVP-12-human-score.yaml](MVP-12-human-score.yaml) | `partial` | Stage 1 browser check / Under Attack shipped (`0.1.0-alpha.1`); stage 0 not built. |
| MVP-13 | [MVP-13-schild-dashboard.yaml](MVP-13-schild-dashboard.yaml) | `superseded` | Multi-gateway direction revised; new work starts from a fresh `SPEC-*`. |
| MVP-14 | [MVP-14-access-lock.yaml](MVP-14-access-lock.yaml) | `partial` | Step 1 (`schild lock`, password/IP/maintenance) shipped (`0.1.0-alpha.1`). |
| MVP-15 | [MVP-15-network-blocking.yaml](MVP-15-network-blocking.yaml) | `partial` | Step 1 (`schild firewall run` nftables web ports, D87) shipped. |
| MVP-16 | [MVP-16-multi-site.yaml](MVP-16-multi-site.yaml) | `partial` | Multi-site routing derived from Caddyfile (D36/D79); explicit `sites` schema not contracted. |
| MVP-17 | [MVP-17-behaviour-and-rate-limits.yaml](MVP-17-behaviour-and-rate-limits.yaml) | `implemented` | Shipped since `0.1.0-alpha.1`. |
| MVP-18 | [MVP-18-distributed-attacks.yaml](MVP-18-distributed-attacks.yaml) | `implemented` | Shipped since `0.1.0-alpha.1` (wave detectors). |
| MVP-19 | [MVP-19-standalone-ingress.yaml](MVP-19-standalone-ingress.yaml) | `implemented` | Default gateway ingress mode (`0.1.0-alpha.1`). |
| MVP-20 | [MVP-20-dashboard-sync-and-agent-api.yaml](MVP-20-dashboard-sync-and-agent-api.yaml) | `superseded` | Only `export:read` on `/agent/v0/monitoring/buckets` exists; central dashboard & export/actions APIs moved to a fresh `SPEC-*`. |
| MVP-21 | [MVP-21-traffic-and-server-monitoring.yaml](MVP-21-traffic-and-server-monitoring.yaml) | `implemented` | Shipped since `0.1.0-alpha.1`. |
| MVP-22 | [MVP-22-requests-and-bots.yaml](MVP-22-requests-and-bots.yaml) | `implemented` | Shipped since `0.1.0-alpha.1` (request ring stores raw IP/UA up to 14 d per D49/D50/D66; `robots.txt` fetch disabled in ingress mode). |
| MVP-23 | [MVP-23-waiting-room.yaml](MVP-23-waiting-room.yaml) | `partial` | Step 1 waiting page under load shipped (`0.1.0-alpha.1`); step 2 queue not built. |
| MVP-24 | [MVP-24-app-logs-and-exceptions.yaml](MVP-24-app-logs-and-exceptions.yaml) | `planned` | Draft only, not built. |
| MVP-25 | [MVP-25-path-policies.yaml](MVP-25-path-policies.yaml) | `planned` | Draft only, not built. |
| MVP-26 | [MVP-26-crowdsec-hub-rules.yaml](MVP-26-crowdsec-hub-rules.yaml) | `implemented` | Shipped since `0.1.0-alpha.1`. |
| MVP-27 | [MVP-27-ha-group.yaml](MVP-27-ha-group.yaml) | `implemented` | Shipped since `0.1.0-alpha.6` (contract: `contracts/cluster.md`, docs: `docs/gateway/03-cluster.md`). |
| MVP-28 | [MVP-28-agent-firewall.yaml](MVP-28-agent-firewall.yaml) | `implemented` | Agent API & rule exceptions shipped (`0.1.0-alpha.1`, default on `0.1.0-alpha.5`). |
| MVP-29 | [MVP-29-crawler-control.yaml](MVP-29-crawler-control.yaml) | `implemented` | Shipped since `0.1.0-alpha.1`. |
| MVP-30 | [MVP-30-dashboard-inbox.yaml](MVP-30-dashboard-inbox.yaml) | `partial` | Rule exception writes shipped; full inbox/sidebar redesign not built. |
| MVP-31 | [MVP-31-debian-packages.yaml](MVP-31-debian-packages.yaml) | `implemented` | Shipped since `0.1.0-alpha.3`. |
| MVP-34 | [MVP-34-website-scope.yaml](MVP-34-website-scope.yaml) | `partial` | Per-website rule repository state (`schild.yaml`) plus website own IPs & manual blocks (Integration API) shipped; remaining settings & dashboard UI open for a new `SPEC-*`. |
| MVP-35 | [MVP-35-integration-api.yaml](MVP-35-integration-api.yaml) | `partial` | Core sessions, traffic/events, exceptions, allowlist, blocks, access, maintenance shipped (`0.1.0-alpha.10`); `/history`, `/settings/{path}`, `/crawlers`, `/human-check`, `website:read` tokens unbuilt. |
| MVP-36 | [MVP-36-audit-log.yaml](MVP-36-audit-log.yaml) | `implemented` | Shipped since `0.1.0-alpha.8` (`contracts/audit.md`). |
| MVP-37 | [MVP-37-caddy-modules.yaml](MVP-37-caddy-modules.yaml) | `implemented` | Hetzner DNS module compiled in (`0.1.0-alpha.7`). |
| MVP-38 | [MVP-38-cluster-servers.yaml](MVP-38-cluster-servers.yaml) | `implemented` | Shipped since `0.1.0-alpha.8`. |
| MVP-39 | [MVP-39-cluster-cloud-lab.yaml](MVP-39-cluster-cloud-lab.yaml) | `partial` | Cloud load-test harness in `tests/testlab/measure/cluster-cloud/`; scenarios `c1`–`c4`, `c7`, `c11`–`c17`, `c20` implemented (`c5`, `c6`, `c8`–`c10` open). |

> Note: `MVP-32` and `MVP-33` were never committed on `main`.

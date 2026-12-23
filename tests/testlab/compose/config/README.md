# Configs of the test lab

TEST ONLY: public test keys (`contracts/testkeys`). Release builds refuse them and the profile `test`.

Each gateway has a `caddy.json` with `apps.schild.site` (what stands in `schild.yaml` elsewhere) and the settings of the modules that differ from their defaults. The adapter `schild` makes the rest of the config of Caddy.

- `dashboard.listen` is `0.0.0.0:8788` inside the container. Only the service `gateway` publishes it, on `127.0.0.1` of the host.
- `dashboard.allowed_hosts` names the hosts under which the smoke opens the dashboards: `gateway`, and `schild-api` for the agent smoke. The dashboard refuses every other name.
- `ingress.trusted_proxies` are the label stripper in front of the website and the load generators, all with fixed addresses. They act like a CDN: `X-Forwarded-For` carries the simulated address of the visitor, from the ranges for documentation. `schild-t12` shares the network of `front-api`, so its requests come from `127.0.0.1`.
- `api`, `api-t12`: profile `test`, nothing is blocked. `shop` and the websites of the compose profile `full` (`wp`, `juice`, `dvwa`): profile `production`, the local rules block.
- `t1/api-agents` is `t1/api` with the server check and its agent listener (`docker-compose.t1.agents.yaml`). `agents_test.go` keeps the two in sync. Only the smoke uses the keys `test-agent-a` and `test-agent-c`, for forged deliveries.

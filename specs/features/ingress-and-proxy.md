---
id: FEAT-01
title: Ingress, Proxy Mode, Live Reload & Readiness
domain: core
status: live
updated: 2026-12-24
summary: Runs schild as an embedded Caddy v2 ingress (default) or HTTP reverse proxy with live Caddyfile reloads, Hetzner DNS ACME, fail-open front proxy, and dedicated readiness listener.
---

# FEAT-01: Ingress, Proxy Mode, Live Reload & Readiness

## 1. Purpose & Scope

Schild operates in two deployment modes feeding the exact same request pipeline (`internal/feature/hot_path/impl/request_path`):

1. **Ingress mode (default):** Embedded Caddy v2 (`v2.11.9`) on ports `80`/`443` with TLS/ACME, loading the operator's Caddyfile with the `schild` directive.
2. **Proxy mode:** Plain HTTP reverse proxy (`listen.proxy`, default `0.0.0.0:8080`, `schild init` writes `127.0.0.1:8080`) behind nginx, Apache, `schild front`, or a load balancer.

## 2. Behavior & Rules

- **`schild` directive ordering:** Registered as `http.handlers.schild` ordered **before `redir`**, so Schild inspects the original request before `rewrite`, `try_files`, `basic_auth`, `reverse_proxy`, or `php_fastcgi`. Every site block reaching a backend (`reverse_proxy`, `php_fastcgi`, `handle_errors`, named routes) must have an unconditional `schild` directive or say `schild off` (`contract/ingress`).
- **`schild off`:** a site block without Schild on purpose. Its requests are not inspected, counted or logged, and the dashboard shows the website without numbers. It holds for the whole site block with its `handle_errors`: with a matcher, in a part of the block, or next to `schild` it is refused. A site block that reaches a backend with neither `schild` nor `schild off` is refused, and the error names both ways.
- **Websites:** in ingress mode every website comes from a site block, and a website is its name: the first host of the block, or `name` in `schild { name intranet }`. Locks, settings and numbers belong to the name. A block without `name` that gets another first host is a new website, and the one before is gone; with `name` it stays the same website whatever its hosts are. Blocks with the same name are one website, and so are blocks without a name that share a host. A name has lower-case letters, digits, hyphens and dots. A block with two names, or with a name in one `schild` and none in another, is refused.
- **The website of a request** is that of the site block Caddy chose. Schild does not match host and path again. Two places go by the `Host` of the request: a site block with neither a host nor a `name`, so that a name of a website with an access lock stays locked on every port, and `schild` in a named route, because several site blocks can use the route (a `name` there is refused). When a website of the Caddyfile has a `name`, one host can be in two websites: then `schild` in a named route counts for the website of the site block that invokes it.
- **Certificate storage:** `ingress.storage` defaults to `<storage.path>/caddy`. `schild init --caddyfile` guides a one-time copy of stock Caddy's storage so rolling back to stock Caddy never loses certificates.
- **Zero-downtime Caddyfile reloads (`schild reload`):** reads `schild.yaml` and `ingress.caddyfile` again and loads both through Caddy, on Linux without closing a listening socket that stays, with a 500 ms drain window. Every load goes through Caddy, that of the dynamic routes included: the app module `schild` checks the Caddyfile before Caddy starts the config and puts the websites in force once the whole config runs. Refused, with the running config in place: another certificate storage, a change of a website with an access lock or the maintenance mode, and files or routes that changed while they were read. Listen addresses may change with a reload.
- **Dynamic routes (`/api/v0/routes`):** a route that is added, changed or removed over the API is loaded and stored at once, and no request is lost meanwhile. The routes are a table in `schild.db`. A start and a reload put them behind the Caddyfile before Caddy adapts it, so a reload has no moment without them, and every check looks at both. A reload is refused while they cannot be read. A start goes on without them and says so, and so does the first start of a version that changes the format of `schild.db`: it adds them a moment later. The files `routes.json` and `routes-handover.json` of 0.1.0-alpha.17 or older are not read: set these routes again over the API. A build without the module `schild.dynamic_routes` does not serve them. Schild stores no Caddyfile of its own: a `<data>/ingress/sent.caddyfile` of 0.1.0-alpha.17 or older is removed at the start when it holds nothing but the Caddyfile and the routes, else the start is refused.
- **WebSockets over a reload:** an open WebSocket stays open for 5 minutes after a reload, that of the dynamic routes included. Schild sets `stream_close_delay` to 5 minutes in every `reverse_proxy` that has none, and a value of the operator wins. Caddy cannot tell `0` from no value: to end WebSockets at once, set `1ms`. Until it ends, a WebSocket runs on the config it began with, so a lock, a removed website or a `schild` in place of `schild off` reaches it after the delay at the latest. Over HTTP/3 it ends earlier when a `grace_period` is over. A stop of the process does not wait for the delay. `/metrics` has, by website, `schild_streams_open`, `schild_streams_on_replaced_config` and `schild_streams_ended_by_reload_total`: they count WebSockets, and no event streams or downloads.
- **A stop always ends:** a stop lets running requests finish for at most 30 seconds, then the process ends. Schild sets `grace_period` to 30 seconds, in a group to `cluster.drain.grace_s`, and a value of the operator wins. Caddy cannot tell `0` from no value: to end requests at once, set `1ms`. At a reload the same time holds for requests over HTTP/3 only; over HTTP/1.1 and HTTP/2 a long download goes on until it is done.
- **Site blocks of modules:** several modules may add site blocks behind the Caddyfile. Schild keeps those of each module apart: a line above each part and `schild ingress validate` name the module. Refused are two modules that name the same host (the error names both), global options, snippets and named routes from a module, and a site block of a module on an address the Caddyfile does not open. Such an error names the module, and so does one of Caddy that only its site blocks cause.
- **Separate listeners:** a site on an address Schild opens for itself (dashboard, metrics, health, agent API, integration API, cluster) is refused at start, reload and `schild validate`, and the error names both.
- **Modules and the config of Caddy:** a module can change the config and refuse it. Every module has made its changes before the first check, and a site without `schild` is refused after them. `schild ingress validate`, `schild preflight` and `schild validate` show such a refusal too, with the settings the modules have in the config.
- **Hetzner DNS ACME:** Compiled-in `github.com/caddy-dns/hetzner/v2` module for wildcard/internal certificates; `schild ingress validate` verifies DNS token permissions (`DNSTokenProblems`).
- **Client attribution:** Uses TCP peer unless peer is in `ingress.trusted_proxies` (rightmost untrusted hop in configured `client_ip_headers`, default `X-Forwarded-For`). Overly broad trusted ranges (`< /8` IPv4 or `< /32` IPv6) are ignored and raise health hint `trusted_proxies_too_broad`.
- **Server headers:** `Server` and `Via` response headers are stripped unless `ingress.expose_server_headers: true`.
- **Dedicated readiness listener (`listen.health`):** Optional HTTP listener (recommended port `8081`) serving `/readyz`, `/health`, `/healthz` without a site `Host` and transparently accepting/discarding PROXY protocol v1/v2 headers for cloud load balancers.
- **Fail-open (proxy mode only):** `schild front` (and nginx/Caddy front templates) fails open **only** on `ECONNREFUSED`, never on timeout (`503`), and never while `<storage>/access/active.json` indicates an active access lock or is unreadable.
- **Caddy plugin (`xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard`):** the same `http.handlers.schild` module and one `schild` directive (`schild` or `schild { config <path> }`, default `$SCHILD_CONFIG` else `/etc/schild/schild.yaml`) in an external Caddy; the Schild instance is held in a `caddy.UsagePool` keyed by its data directory. `caddy reload` keeps the running instance (same gate, no second SQLite handle) and takes changed settings of the schild.yaml over; it refuses, by name, a change of a setting that only a start reads, it refuses every reload while an access lock or a maintenance mode is on (Schild does not know the sites of such a Caddyfile), and a failed reload leaves the settings as they were. A config without schild stops the instance. Under `schild run` the ingress check refuses the plugin's `config` option. All sites of such a Caddy are one website, so `name` is refused there.

## 3. Interfaces & Configuration

- **Config (`schild.yaml`):** `ingress.caddyfile`, `ingress.storage`, `ingress.trusted_proxies`, `ingress.client_ip_headers`, `ingress.expose_server_headers`, `listen.proxy`, `listen.health`, `upstream.url`, `upstream.site_hosts`.
- **Caddyfile:** `schild`, `schild { name <website> }`, `schild off`.
- **CLI:** `schild init --caddyfile|--upstream`, `schild run`, `schild preflight`, `schild ingress validate [--adapt-only]`, `schild reload [--force]`, `schild front`, `schild health`.
- **Caddy plugin:** `gateway/caddyplugin/` (app module `schild`, `README.md`), built with `xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard`. `gateway/caddyplugin` alone is the core without the modules. It refuses to start without the modules `schild.hot_path` and `schild.storage`; with these two alone it starts, and nothing inspects the requests. Settings of a module that the build lacks are refused, and the module is named.
- **Contracts:** [`contracts/ingress-order.md`](../../contracts/ingress-order.md), [`contracts/config/schild.schema.json`](../../contracts/config/schild.schema.json).

## 4. Invariants & Acceptance Criteria

- **AC-1:** A Caddyfile reaching `reverse_proxy` or `php_fastcgi` without an unconditional `schild` directive (and without `schild off`) is refused by `schild run`, `preflight`, and `ingress validate`.
- **AC-2:** `schild reload` swaps the Caddyfile on Linux without resetting active connections, serves the dynamic routes without a break, and refuses changes that would drop an active access lock or maintenance page.
- **AC-3:** `listen.health` answers `200`/`503` identically with or without PROXY protocol v1/v2 headers.
- **AC-4:** `schild front` fails open strictly on `ECONNREFUSED` when no access lock is active and returns `503` on timeout or active/unreadable lock state.
- **AC-5:** A Caddy built with `gateway/caddyplugin` serves sites with the `schild` directive (`schild` or `schild { config <path> }`); `caddy reload` keeps the instance and takes a changed schild.yaml over, a config whose site blocks name two schild.yaml is refused, and the instance stops when the directive leaves the config, without leaking goroutines, listeners or SQLite handles.
- **AC-6:** With `schild` in a site block the website has the name of the first host; with `schild { name intranet }` it has that name, and every request of the block belongs to it.
- **AC-7:** With `schild off` a site block that reaches a backend loads, and its requests reach no stage of the gate.
- **AC-8:** A route that is added or changed over the API is in the table of `schild.db`, outlives a restart, and its load loses no request; a `routes.json` in the data directory is not read.
- **AC-9:** Two modules that add a site block for the same host: the config is refused, and the error names both modules.
- **AC-10:** With a `reverse_proxy` without `stream_close_delay`, an open WebSocket stays open over a reload and is counted on the replaced config; with a value of its own the `reverse_proxy` keeps it.
- **AC-11:** A gateway outside a group with an open WebSocket over HTTP/2 that is told to stop ends within the grace period of 30 seconds.

## 5. Known Gaps & Non-Goals

- A WebSocket over HTTP/2 or HTTP/3 (extended CONNECT) does not open on a site with `schild`: the gate reads a request to its end before it passes it on, and such a request has no end. The gateway does not offer WebSockets over HTTP/2, so browsers take HTTP/1.1.
- Upstream URLs with path prefixes are not supported in proxy mode.
- Hetzner DNS ACME is verified against a mock API and test CA (no live public CA order in CI).

## 6. Code & Verification Map

- **Implementation:** `gateway/internal/core/caddymodule/`, `gateway/internal/core/gateway_of_config/`, `gateway/internal/feature/hot_path/caddymodule/` (the handler and the directive `schild`), `gateway/internal/feature/{hot_path,cluster,accesslock}/for_caddy_config/` (the rules a config has to keep), `gateway/internal/feature/hot_path/impl/reload_socket/`, `gateway/caddyplugin/`, `gateway/internal/core/run.go`, `gateway/internal/lib/clientip/`, `gateway/internal/feature/hot_path/impl/attribution/`, `gateway/internal/host/failopen/`, `gateway/internal/core/caddyfile.go`, `gateway/internal/core/ingress.go`, `gateway/internal/core/running_caddyfile.go`, `gateway/internal/core/caddy_config/`, `gateway/internal/feature/preflight/` (`schild preflight`, and what `schild run` checks; each module brings its own checks in `for_preflight/`), `gateway/internal/feature/setup_wizard/`, `gateway/internal/feature/status_command/`, `gateway/internal/feature/dynamic_routes/`, `gateway/cmd/schild/`
- **Contracts:** `contract/ingress/`, `contracts/vectors/ingress-order/`
- **Tests:** `gateway/internal/core/caddy_config/*_test.go`, `gateway/internal/core/caddymodule/*_test.go`, `gateway/internal/feature/hot_path/{caddymodule,for_caddy_config,impl/reload_socket}/*_test.go`, `gateway/caddyplugin/*_test.go`, `gateway/internal/host/failopen/*_test.go`, `gateway/caddyplugin/ingressload_test.go`, `gateway/internal/core/ingressreload_test.go`, `gateway/internal/core/routes_reload_test.go`, `gateway/internal/core/open_streams_test.go`
- **Related ADRs:** [`ADR-0002`](../adr/0002-no-sync-storage-in-hot-path.md), [`ADR-0003`](../adr/0003-bounded-waf-and-fail-closed.md), [`ADR-0007`](../adr/0007-separate-listeners-and-auth-models.md), [`ADR-0014`](../adr/0014-embedded-caddy-ingress-runtime.md), [`ADR-0015`](../adr/0015-static-single-binary-and-embedded-ui.md)

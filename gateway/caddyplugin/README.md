# gateway/caddyplugin — Schild as a Caddy plugin

A thin entry package that puts the Schild protection from `schild run` into
an existing Caddy v2 built with [xcaddy](https://github.com/caddyserver/xcaddy).
The `schild` directive is the same `http.handlers.schild` module of
`internal/feature/hot_path/caddymodule` that the standalone `schild` binary embeds, plus a
Caddy app module (`schild`) that owns the Schild instance when no
`schild run` process is around.

## Build

```sh
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard
```

`caddyplugin/standard` is the core with all modules, as in the `schild` binary.
`caddyplugin` alone is the core. It needs the modules `schild.hot_path`, which is the way
of a request, and `schild.storage`, which keeps `schild.db`, and refuses to start without
them. With these two it passes requests on, but nothing inspects them. A build without one
of the other modules does not have what
that module does, and schild does not warn about it: a stored access lock, for example, is
not enforced without `schild.accesslock`.

The resulting `caddy` binary serves your sites, terminates TLS/ACME and
hands every request of a site with the `schild` directive to the Schild gate.
You keep your Caddyfile; nothing else changes.

Unlike the standalone `schild` binary (`cmd/schild`), `gateway/caddyplugin`
intentionally does **not** register `dns.providers.hetzner`
(`github.com/caddy-dns/hetzner/v2`), so you can freely combine it with any
`--with github.com/caddy-dns/...` plugin in your `xcaddy` build without
module-ID collisions.

## Caddyfile

Add the one `schild` directive to a site block, before the handlers Schild
has to inspect (the directive is ordered before `redir`, as in the embedded
Caddy of `schild run`):

```caddyfile
{
	email you@example.org
}

example.com {
	schild {
		config /etc/schild/schild.yaml
	}
	reverse_proxy 127.0.0.1:3000
}
```

- `schild` alone uses the default configuration: `$SCHILD_CONFIG`, else
  `/etc/schild/schild.yaml`.
- `schild { config <path> }` names another schild.yaml. One Caddy runs one
  Schild instance (one gate, one set of counters, one SQLite database), so
  every site block has to name the same file.
- Every site that reaches a backend (`reverse_proxy`, `php_fastcgi`,
  `handle_errors`) needs the directive, just as under `schild run`; a plain
  `file_server` site may leave it out.

The schild.yaml is the same file `schild run` reads: `storage.path` (data
directory with `schild.db`), `waf` (limits for requests), `retention`,
`listen.metrics` (default `127.0.0.1:9101`). The settings of the modules are not in
it, see "Settings of the modules". Its
`listen.proxy` and `upstream` are not used in the plugin: Caddy serves the
sites; the `reverse_proxy` in the site block (not `upstream.url`) names the
application. `config.ParseSite` still validates the file as a whole, so
`upstream.url` has to be present and valid unless `ingress.caddyfile` is set —
the plugin never dials it. Do not set `ingress.caddyfile` in a schild.yaml
used by the plugin: that Caddyfile and its `schild` directive belong to
`schild run`'s embedded Caddy, and the plugin's Caddy is the one that serves
the sites. Start with a schild.yaml written by `schild init` (its
`upstream.url` may stay; it only has to be valid) and change what you need.

Schild logs through Caddy, under the logger name `schild`: the `log` options
of your Caddyfile decide where the lines go, their level and their format.
After a reload they follow the new config. With `--adapter schild` and no
Caddyfile (proxy mode), `SCHILD_LOG_LEVEL` (default `info`),
`SCHILD_CADDY_LOG_LEVEL` (default `warn`) and `SCHILD_LOG_FORMAT` (`json`,
`text`) set the log up on `stderr`.

## Settings of the modules

The rules, the allowlist, the dashboard, the agent API and the other modules have
their settings in Caddy's JSON at `apps.schild.modules.<name>`. A Caddyfile has no
place for them: with a Caddyfile every module of the build runs with its defaults.
For other settings run Caddy with JSON: `caddy adapt --config Caddyfile --pretty >
caddy.json`, then add the app `schild` with the settings you change. Every module of the
build runs, also when it is not named there. To switch one off, use its own setting, such
as `"agentapi": { "enabled": false }`.

```json
{
  "apps": {
    "schild": {
      "modules": {
        "dashboard": { "listen": "127.0.0.1:9788" },
        "waf": { "crs": { "state": "detect" } }
      }
    }
  }
}
```

The module `cluster` needs `--adapter schild`.

## Caddyfile bootstrap

`caddy run --config Caddyfile` bootstraps Schild from the Caddyfile alone:
the `schild` directive acquires the instance named by `config` (or the
default schild.yaml) when Caddy provisions the config, and the first start
prints the dashboard setup code to the Caddy log (`setup_code`). The
metrics listen on the address of the schild.yaml, the dashboard and the agent API on
their defaults, as under `schild run`.

A Caddyfile with `schild { config <path> }` under `schild run` is refused by
its ingress check: the standalone binary uses the schild.yaml that started
it. The option is for the plugin only.

## `--adapter schild`

The config adapter `schild` turns a `schild.yaml` into Caddy JSON, so
`caddy run --config /etc/schild/schild.yaml --adapter schild` needs no
Caddyfile of its own: in proxy mode it serves `listen.proxy` in front of
`upstream.url`, with `ingress.caddyfile` it serves that Caddyfile after the
check that every backend sits behind `schild`. The admin API listens on
`caddy-admin.sock` (mode 0600) in the data directory, not on TCP. The content
of `schild.yaml` is part of the config, in the app `schild`.

The adapter also reads its own output, with the settings of the modules edited:
`caddy run --config /etc/schild/caddy.json --adapter schild`. It takes
`apps.schild.site` (the copy of `schild.yaml`) and `apps.schild.modules` from the file
and makes the rest anew.

## Host commands

Each module brings its commands, so your Caddy has them as well: `caddy lock`,
`caddy allow`, `caddy token` and so on (`caddy help` lists them). They read the
schild.yaml of `--config`, else `$SCHILD_CONFIG`, else `/etc/schild/schild.yaml`.
`init`, `preflight`, `ingress`, `status`, `health`, `front`, `logcheck` and
`audit` are in the binary `schild` only.

The host commands of `schild` (`schild lock`, `schild rules`, `schild
dashboard …`) reach the gateway through Caddy's admin API, at
`/schild/control`. Caddy serves that API without a password. On a network port
(Caddy's default, `localhost:2019`) every program on the host could call it,
so the route answers `403` there. It works on a unix socket, whose file
permissions say who can open it. `--adapter schild` sets
the socket up; in a Caddyfile it is `admin unix//path/to/admin.sock|0600`.

## Reload lifecycle

The Schild instance is held in a `caddy.UsagePool`, keyed by its data
directory. Every Caddy config that uses the directory holds one reference:

- `caddy reload` **keeps** the running instance: same gate, no reset of
  counters, no second SQLite handle. Changed settings of the schild.yaml are
  taken over into it.
- For now, some settings are only read at a start (`listen.metrics`, limits, the modules
  `cluster`, `monitoring` and `waf`, which modules run, and others). A reload that changes one of them is refused
  and names it: restart Caddy to apply it.
- While an access lock or the maintenance mode is on, `caddy reload` is
  refused: schild cannot tell whether your Caddyfile still serves the website
  with it. End it first (`schild lock off WEBSITE`, or in the dashboard).
- A reload that fails, for whatever reason, leaves the instance running with
  the settings it had.
- A reload without the `schild` directive, or `caddy stop`, **stops** the
  instance: background loops cancelled, listeners shut down, events and
  summaries flushed, SQLite closed.
- `caddy validate` checks the schild.yaml and opens neither the store nor a
  listener.

## How it works

- `internal/feature/hot_path/caddymodule` registers `http.handlers.schild` and the
  `schild` directive (ordered before `redir`). Its `Provision` asks the
  `schild` app module (`gateway_of_config.GatewayProvider`) for the gateway, in the
  `schild` binary as well. Caddy starts its apps in random order: a request that arrives
  before `schild` has started waits for it, up to 10 seconds, then it is
  answered 503.
- `gateway/caddyplugin` registers the app module `schild` (`schild`) and
  finds the modules of the build in the Caddy namespace `schild` (`modules.go`).
  Its `Provision` only checks (the schild.yaml, its certificates, the database); its `Start` builds the instance with `core.NewGateway`
  and opens the listeners Schild owns (dashboard, metrics, health, agent API, integration API). The
  site listeners stay with Caddy. Its `Cleanup` calls `UsagePool.Delete`; the
  pool's `Destruct` is `App.Stop`.

## Tests

`go test ./caddyplugin/` runs the directive parsing, the UsagePool
share/reload/stop lifecycle, a `caddy.Load` → serve → reload → stop cycle
and every way to load a Caddyfile (see `directive_test.go`,
`lifecycle_test.go`, `e2e_test.go`).

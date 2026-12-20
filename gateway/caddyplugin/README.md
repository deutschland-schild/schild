# gateway/caddyplugin — Schild as a Caddy plugin

A thin entry package that puts the Schild protection from `schild run` into
an existing Caddy v2 built with [xcaddy](https://github.com/caddyserver/xcaddy).
The `schild` directive is the same `http.handlers.schild` module of
`internal/hotpath/caddymod` that the standalone `schild` binary embeds, plus a
Caddy app module (`caddy.app.schild`) that owns the Schild instance when no
`schild run` process is around.

## Build

```sh
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin
```

The resulting `caddy` binary serves your sites, terminates TLS/ACME and
hands every request of a site with the `schild` directive to the Schild gate.
You keep your Caddyfile; nothing else changes.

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
- `schild { config <path> }` names the schild.yaml of the Schild instance of
  the site block. All site blocks that name the same schild.yaml share one
  instance (the same gate, counters and SQLite database).
- Every site that reaches a backend (`reverse_proxy`, `php_fastcgi`,
  `handle_errors`) needs the directive, just as under `schild run`; a plain
  `file_server` site may leave it out.

The schild.yaml is the same file `schild run` reads: `storage.path` (data
directory with `schild.db`), `waf`, `rules`, `allowlist`, `geo`,
`listen.dashboard` (default `127.0.0.1:8788`), `listen.metrics` (default
`127.0.0.1:9101`), `agent_api.listen` (default `127.0.0.1:8789`). Its
`listen.proxy` and `upstream` are not used in the plugin: Caddy serves the
sites. Start with a schild.yaml written by `schild init` (its `upstream.url`
may stay; it only has to be valid) and change what you need.

## Caddyfile bootstrap

`caddy run --config Caddyfile` bootstraps Schild from the Caddyfile alone:
the `schild` directive acquires the instance named by `config` (or the
default schild.yaml) when Caddy provisions the config, and the first start
prints the dashboard setup code to the Caddy log (`setup_code`). The
dashboard, metrics and agent API listen on the addresses of the schild.yaml,
as under `schild run`.

A Caddyfile with `schild { config <path> }` under `schild run` is refused by
its ingress check: the standalone binary uses the schild.yaml that started
it. The option is for the plugin only.

## Reload lifecycle

The Schild instance is held in a `caddy.UsagePool`, keyed by the resolved
schild.yaml path, its content digest and its data directory. Every
`http.handlers.schild` handler holds one reference:

- `caddy reload` with the same schild.yaml **shares** the running instance
  (same gate, no reset of counters, no second SQLite handle).
- A reload that names another schild.yaml, or after the file changed,
  **replaces** it: the old instance (same data directory) stops first so its
  listeners and SQLite file are free, the new one starts, and the pool entry
  of the old key ends with its last handler.
- A reload without the `schild` directive, or `caddy stop`, **stops** the
  instance when the last handler is cleaned up: background loops cancelled,
  listeners shut down, events and summaries flushed, SQLite closed.

## How it works

- `internal/hotpath/caddymod` registers `http.handlers.schild` and the
  `schild` directive (ordered before `redir`). Its `Provision` first uses a
  gate bound with `caddymod.Bind` (the standalone `schild` binary). Without
  a bound gate it asks the `schild` app module (`caddymod.ExternalProvider`)
  for the gate of the instance, then `Validate` and `Cleanup` ask that hold
  of the plugin (`ExternalGate`).
- `gateway/caddyplugin` registers the app module `schild` (`caddy.app.schild`)
  and implements `Acquire`: `caddy.UsagePool.LoadOrNew` builds the instance
  with `app.NewSession` (`internal/app/caddysession.go`), which is `app.New`
  plus the listeners Schild owns (dashboard, metrics, health, agent API,
  integration API) and the background loops, without the embedded Caddy.
  `Cleanup` calls `UsagePool.Delete`; the pool's `Destruct` is
  `app.Session.Cleanup`.

## Tests

`go test ./caddyplugin/` runs the directive parsing, the UsagePool
share/replace/stop lifecycle, a `caddy.Load` → serve → reload → stop cycle
and the `Bind` mode of the standalone binary (see `directive_test.go`,
`lifecycle_test.go`, `e2e_test.go`).

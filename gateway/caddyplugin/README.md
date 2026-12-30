# gateway/caddyplugin — Schild as a Caddy plugin

A thin entry package that puts the Schild protection from `schild run` into
an existing Caddy v2 built with [xcaddy](https://github.com/caddyserver/xcaddy).
The `schild` directive is the same `http.handlers.schild` module of
`feature/hot_path/caddymodule` that the standalone `schild` binary embeds, plus a
Caddy app module (`schild`) that owns the Schild instance when no
`schild run` process is around.

## Build

```sh
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
# Full Schild Gateway bundle (all modules):
xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard
# Minimal WAF-only profile (core + schild.limits + schild.storage + schild.waf):
xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/waf
```

`caddyplugin/standard` is the core with all modules, as in the `schild` binary.
`caddyplugin/waf` is the minimal WAF profile (`schild.limits`, `schild.storage`, `schild.waf`:
OWASP CRS, CrowdSec Hub and local rules) without dashboard, cluster or other optional modules;
combine it with individual `--with .../feature/<name>/caddymodule` modules as needed.
`caddyplugin` alone is the core. It needs the modules `schild.limits`, which is the way
of a request, and `schild.storage`, which keeps `schild.db`, and refuses to start without
them. With these two it passes requests on, but nothing inspects them. A build without one
of the other modules does not have what
that module does, and schild does not warn about it: a stored access lock, for example, is
not enforced without `schild.accesslock`.

### Single modules

Take the core, the two modules it needs, and those you want:

```sh
schild=github.com/deutschland-schild/schild/gateway
xcaddy build \
  --with $schild/caddyplugin \
  --with $schild/feature/storage/caddymodule \
  --with $schild/feature/hot_path/caddymodule \
  --with $schild/feature/waf/caddymodule
```

For now this needs a checkout: `gateway/go.mod` names a version of `contract` that is too old for
the gateway. Add `--replace` for `gateway` and `contract` as in
[examples/slow_requests](../examples/slow_requests/README.md).

Every module builds and starts without the others
([from_outside](from_outside/single_modules_test.go) tests each one). It then does without what the
others know. `caddy list-modules` shows what a binary has.

The data directory has to exist before the first start with `--adapter schild`: the admin socket
lies in it, and only the `schild` binary makes the directory itself.

### A module of your own

A module can live in your repository. Write it against the public packages, `gateway/core/*` and
`gateway/feature/<name>`, and add it with one more `--with`. Go refuses an import of
`gateway/internal`. [examples/slow_requests](../examples/slow_requests/README.md) is a small one to
start from: a setting in the Caddyfile, a counter, and a look at every finished request.

The API of these packages is unstable: it can change in any release. Build against one version of
the gateway, and read the changes before you take the next.

### What you get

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
	schild {
		node_name web-1
	}
}

example.com {
	schild
	reverse_proxy 127.0.0.1:3000
}
```

- The settings are in the global option `schild { … }` of the same Caddyfile. Without it
  schild runs with its defaults and the data directory `/var/lib/schild`.
- One Caddy runs one Schild instance: one gate, one set of counters, one SQLite database.
- Every site that reaches a backend (`reverse_proxy`, `php_fastcgi`,
  `handle_errors`) needs the directive, just as under `schild run`; a plain
  `file_server` site may leave it out.

Give a site a name and Schild treats it as a website of its own, with its own numbers in the
dashboard, access lock, browser check and crawler rules:

```caddyfile
shop.example.com {
	schild {
		name shop
	}
	reverse_proxy 127.0.0.1:3000
}
```

- All sites without a name are one website together, `default`. It is always in the list.
- Site blocks with the same name are one website.
- A `schild` in `handle_errors` needs no name: it belongs to the website of its site block. When
  the block has several websites, or the handler comes from a named route, that is not clear. It
  belongs to `default` then, the access lock of the others does not hold for it, and the
  dashboard and the log say so. Write the name there.
- Every other `schild` without a name belongs to `default`, also next to one with a name.
- Schild reads the hosts of a named website from your sites. An exception from a rule for one of
  its pages, and reading its `robots.txt`, need one. A host that a site of another website
  answers too, on another port for example, does not count, because the exception would hold
  there as well. A site block without a host has none. `default` never lists hosts.
- `waf` in a site block (`schild { waf { crs detect } }`) overrides global repository modes
  (`off` / `detect` / `block`) for that website (or `default` when unnamed). Two handlers of
  the same website must not set conflicting `waf` blocks. A site block cannot enable a
  repository that is `off` globally.
- With `--adapter schild` Schild reads the sites itself, and none of the host/error-page limits apply.

Proxies in front of Caddy are Caddy's own options, `trusted_proxies` and
`client_ip_headers` in `servers`. schild takes the client address from Caddy. With
`trusted_proxies` it needs `trusted_proxies_strict` too: without that, Caddy believes the
first address of the header, which any client can write.

Schild logs through Caddy, under the logger name `schild`: the `log` options
of your Caddyfile decide where the lines go, their level and their format.
After a reload they follow the new config.

## Settings of the modules

The rules, the allowlist, the dashboard, the agent API and the other modules each have a
block in the global option `schild`. In Caddy's JSON the same settings lie at
`apps.schild.modules.<name>`, under the same names. Every module of the build runs, also
when it is not named. To switch one off, use its own setting.

```caddyfile
{
	schild {
		node_name web-1
		data_dir /var/lib/schild
		dashboard 127.0.0.1:9788
		waf {
			crs {
				mode detect
			}
		}
		agent_api off
	}
}
```

What the Caddyfile sets is fixed: the dashboard shows it and cannot change it. What it
leaves out, or sets to the word `dashboard`, is chosen in the dashboard.

The first start prints the setup code of the dashboard to the Caddy log (`setup_code`).

The module `cluster` needs `--adapter schild`.

## `--adapter schild`

The config adapter `schild` reads the same Caddyfile as Caddy's own:
`caddy run --config /etc/caddy/Caddyfile --adapter schild`. In addition it checks that every
backend sits behind `schild`, tells schild which websites the Caddyfile has, keeps the
certificates in the data directory unless the option `storage` says otherwise, and puts the
admin API on `caddy-admin.sock` (mode 0600) in the data directory, not on TCP. `schild run`
uses this adapter.

## Host commands

Each module brings its commands, so your Caddy has them as well: `caddy lock`,
`caddy allow`, `caddy token` and so on (`caddy help` lists them). They read the
Caddyfile of `--config`, else `$SCHILD_CONFIG`, else `/etc/schild/Caddyfile`.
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
  counters, no second SQLite handle. Changed settings are
  taken over into it.
- Repository modes (`waf.crs.mode`, `waf.crowdsec.mode`, `waf.local.mode`) switch
  live between `detect` and `block` on `caddy reload`. Other settings are only read at
  a start (limits, `cluster`, `monitoring`, WAF paranoia level or switching a repository
  across `off`, which modules run, and others). A reload that changes one of them is refused
  and names it: restart Caddy to apply it.
- While an access lock or the maintenance mode is on, `caddy reload` is
  refused: schild cannot tell whether your Caddyfile still serves the website
  with it. End it first (`schild lock off WEBSITE`, or in the dashboard).
- A reload that fails, for whatever reason, leaves the instance running with
  the settings it had.
- A reload without the `schild` directive, or `caddy stop`, **stops** the
  instance: background loops cancelled, listeners shut down, events and
  summaries flushed, SQLite closed.
- `caddy validate` checks the settings and opens neither the store nor a
  listener.

## How it works

- `feature/hot_path/caddymodule` registers `http.handlers.schild` and the
  `schild` directive (ordered before `redir`). Its `Provision` asks the
  `schild` app module (`gateway_of_config.GatewayProvider`) for the gateway, in the
  `schild` binary as well. Caddy starts its apps in random order: a request that arrives
  before `schild` has started waits for it, up to 10 seconds, then it is
  answered 503.
- `gateway/caddyplugin` registers the app module `schild` (`schild`) and
  finds the modules of the build in the Caddy namespace `schild` (`modules.go`).
  Its `Provision` only checks (the settings, the certificates, the database); its `Start` builds the instance with `core.NewGateway`
  and opens the listeners Schild owns (dashboard, metrics, health, agent API, integration API). The
  site listeners stay with Caddy. Its `Cleanup` calls `UsagePool.Delete`; the
  pool's `Destruct` is `App.Stop`.

## Tests

`go test ./caddyplugin/` runs the directive parsing, the UsagePool
share/reload/stop lifecycle, a `caddy.Load` → serve → reload → stop cycle
and every way to load a Caddyfile (see `directive_test.go`,
`lifecycle_test.go`, `e2e_test.go`). `go test ./caddyplugin/from_outside/` builds Caddys from a Go
module outside of this repository and starts them.

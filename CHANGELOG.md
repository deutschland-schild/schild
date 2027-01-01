# Changelog

Notable changes per release. Architectural decisions live in [specs/adr/](specs/adr/README.md).

The section of a version becomes the text of its GitHub release, so its heading stays `## <version>`. The date of a release is the one GitHub shows.

## 0.1.0-alpha.20

Small fix release for `quiet` allowlist entries and clearer event explanations in the dashboard.

### Fixes

- **Allowlist `quiet` now also skips Ereignisse & hourly summaries (`RFC-0187`, `#197`):** Requests matching an operator `bypass_waf` entry with `quiet` enabled no longer write request events or increment hourly event summaries (whether passed or answered by a website access lock or maintenance page). Hard-limit refusals, incidents, audit entries, and full logging for non-quiet own addresses remain kept.
- **Event list & detail UX for non-WAF stops (`#197`):** Answered non-WAF stages (access lock / maintenance `503`, crawler policy, rate limit, browser check, website block) now record their decision source in the event `summary` (and expose it on `EventDetail`). The Dashboard shows the actual reason in the **Grund** column instead of `–`, stops claiming a „Sperrseite mit Vorfallnummer“ when no incident exists, clarifies the **Eigene IP** note on access-lock/limit blocks, shows the website hostname in multi-site session timelines, and clarifies the password + own-IPs rule in the Zugriffsschutz dialog.

### Upgrade

- **From `0.1.0-alpha.19`:** Replace the image tag or binary and restart. No database migration or Caddyfile change required.

## 0.1.0-alpha.19

Allowlist improvements for monitoring and daily operations, the `fleet:blocks` Agent API scope and internal Lab & Fleet Server v1 (`RFC-0146` / `ADR-0013`), plus dependency security fixes and automated OSV scanning.

### Allowlist: quiet bypass & in-place editing

- **Quiet `bypass_waf` entries (`RFC-0187`, `#188`):** Optional boolean `quiet` flag (default `false`) on operator `bypass_waf` allowlist entries (`quiet on` in the Caddyfile, `--quiet` on `schild allow`, `quiet: true` in the Dashboard API and UI checkbox „Nicht in Anfragen & Traffic erfassen“). Matching requests skip `Monitor.Finished` completely so recurring uptime and health-check pings no longer appear in Dashboard „Anfragen“, Integration API `/integration/v0/requests`, request exports, or traffic summaries/charts. Replicated across clusters via `SharedTable("allowlist")` (SQLite migration v7 `allowlist_quiet`).
- **Edit stored allowlist entries in place (`#193`):** New `PATCH /api/v0/allowlist/{id}` endpoint and „Bearbeiten“ button in the Dashboard („Eigene IPs“) to change an existing stored entry's IP/CIDR/host, label, level (`no_block`/`bypass_waf`), `quiet` flag, or TTL without deleting and re-creating it. Config entries from the Caddyfile stay read-only (`409 Conflict`). Writes transactional `Before`/`After` diffs (`allowlist.update`) to the audit log and replicates across clusters.

### Lab & Fleet Server v1 (`RFC-0146`, `ADR-0013`)

- **Gateway Agent API `fleet:blocks` scope (`#146`):** Added the `fleet:blocks` token scope (`author.Fleet`) on `gateway/feature/agent_api`, enabling fleet-wide direct-IP block propagation across independently hosted gateways.
- **Internal Lab & Fleet Server v1 (`#146`):** Added the two-zone Fleet server (`fleet.db` isolated from IP-free `store.db`), gateway groups, auto/suggest block propagation with guardrails, live SSE event ring, Lab Dashboard Fleet UI („Eigene Gateways“), and the local 1-lab + 2-gateway Caddyfile sandbox (`mise run //lab:fleet:local`). Note: `schild-lab` remains in development and is not yet shipped as a release binary/image.

### Security, dependencies & docs

- **OSV / Scorecard fixes & CI workflow (`#190`, `#192`):** Resolved all 64 open OSV / OpenSSF Scorecard advisories plus newly published `glob` and `js-yaml` advisories (including upgrading OpenTelemetry OTLP exporters in `gateway/` to `v1.48.0` / `otlplog v0.24.0`), added `.github/workflows/osv.yml` (pinned SHA-256-verified `osv-scanner v2.8.1`), and enforced a 3-day release cooldown for manual `npm`/`pnpm` updates (`site/.npmrc`, `dashboard/pnpm-workspace.yaml`).
- **Documentation (`#186`, `#189`):** Documented `xcaddy` builds and `caddyplugin/standard` / `caddyplugin/waf` profiles in `docs/gateway/00-installieren.md` and `/developers`, and updated stale source links on `/developers`.

### Upgrade

- **From `0.1.0-alpha.18`:** Replace the image tag or binary and restart. `schild run` automatically applies SQLite schema migration v7 (`allowlist_quiet`, adding `quiet INTEGER NOT NULL DEFAULT 0` to `allowlist`) after writing `schild.db.backup-v6` next to `schild.db`. In a cluster, upgrade all nodes promptly so `SharedTable("allowlist")` resumes syncing the updated schema cleanly.
- **From `0.1.0-alpha.17` or older:** Read the `0.1.0-alpha.18` upgrade section below (`schild.yaml` was replaced by a single Caddyfile).

## 0.1.0-alpha.18

The Caddyfile is the only configuration: `schild.yaml` is gone, and nothing translates it. The `schild` binary moves to Caddy's own command line (RFC-0153), and the old forms of `schild run` are refused. Read "Upgrade" before you update.

### Breaking: command line, socket and log

- **Breaking:** `schild run -config FILE` is `schild run --config FILE`. A bare `schild run` works as before: it reads `$SCHILD_CONFIG`, else `/etc/schild/Caddyfile`.
- **Breaking:** `schild run -data DIR` is gone. Set `data_dir DIR` in `schild { … }`.
- **Breaking:** `data_dir` of the Caddyfile wins over `SCHILD_DATA_DIR`, as every other setting in the file wins. The variable counts when the file has no `data_dir`, and without both it is `/var/lib/schild`. If you set the variable to another directory and your file names one too, remove `data_dir` from the file before the update: else Schild starts with the directory of the file.
- **Breaking:** `schild run -check` is gone. Use `schild preflight`.
- **Breaking:** the log comes from Caddy, as JSON on stderr. Before, it went to stdout. The logger name is `schild`, and the keys are `level` (lower case), `ts`, `logger` and `msg`. The `log` options of the Caddyfile decide what is logged. `SCHILD_LOG_LEVEL`, `SCHILD_CADDY_LOG_LEVEL` and `SCHILD_LOG_FORMAT` have no effect on `schild run`.
- **Breaking:** the local socket is `<data>/caddy-admin.sock`, the admin API of Caddy with mode `0600`. It replaces `<data>/control/schild.sock`. The other host commands keep their names and flags.
- **Breaking:** `schild ingress reload` is gone. Use `schild reload`, with `--force` for an unchanged Caddyfile. It has no `--check` and no `--json`, and the audit log names `config:caddyfile` in place of the user.
- **Breaking:** `schild ingress load` is gone. A program writes the Caddyfile and runs `schild reload`.
- **Breaking:** the gateway keeps no Caddyfile of its own (`<data>/ingress/sent.caddyfile`). See "Upgrade".

### Breaking: `schild.yaml` is gone

- **Breaking:** the whole configuration is a Caddyfile, `/etc/schild/Caddyfile` by default. The global option `schild { … }` holds the settings of the gateway and one block per module. The websites are site blocks, and what holds for one of them stands in its `schild` block. A `schild.yaml` is not read and not translated. `schild init` writes a Caddyfile to start with: `--caddyfile FILE` one that imports yours, `--upstream URL` one for schild behind a web server.
- **Breaking:** a value in the Caddyfile is fixed. The dashboard and the agent API show it and refuse to change it. Before, a value set there won over the file. Leave a setting out, or give it the value `dashboard`, to choose it in the dashboard.
- **Breaking:** no proxy is trusted by default. Before, `127.0.0.1` and `::1` were. Behind a web server set `servers { trusted_proxies static … }`, as `schild init --upstream` does. Only `static` ranges are accepted, and every `servers` option that names proxies has to name the same ones.

  | In `schild.yaml` | In the Caddyfile |
  | --- | --- |
  | `node_name`, `profile` | the same keys in `schild { … }` |
  | `storage.path` | `data_dir` in `schild { … }` |
  | `listen.health` | `health` in `schild { … }` |
  | `listen.proxy`, `upstream.url` | a site with `reverse_proxy`, such as `http://:8080` |
  | `upstream.timeout_ms` | `response_header_timeout` of the `transport http` in `reverse_proxy` |
  | `ingress.caddyfile` | `import FILE`, or the sites themselves |
  | `ingress.storage` | Caddy's option `storage file_system DIR`, else `<data_dir>/caddy` |
  | `ingress.trusted_proxies`, `ingress.client_ip_headers` | the same names in Caddy's option `servers` |
  | `ingress.unprotected_sites` | `schild off` in the site block |
  | `ingress.expose_server_headers` | `limits.expose_server_headers` |
  | `websites.<id>.rules` | `schild { waf { … } }` in the site block |
  | `waf.request_body_limit_bytes`, `waf.raw_body_limit_bytes` | `limits.request_body_limit`, `limits.raw_body_limit`, with a unit: `12.5MiB` |
  | `waf.body`, `waf.requests`, `waf.connections` | the same keys in `limits`. In `body`, `max_in_flight_bytes` is `max_in_flight_size`, and `max_waiting_bytes…` is `max_waiting_size…` |
  | `waf.eval_timeout_ms`, `waf.queue_wait_ms` | `waf.eval_timeout`, `waf.queue_wait`, with a unit: `1s`, `100ms` |
  | `waf.max_concurrent_evals` | the same key |
  | `waiting_page.enabled` | `limits.waiting_page` |
  | `rules.crs`, `rules.crowdsec`, `rules.local` | `waf.crs`, `waf.crowdsec`, `waf.local`. `state` is `mode`, `crowdsec.interval_s` is `auto_update_interval`, `crowdsec.settling_s` is `settling` |
  | `listen.dashboard`, `listen.metrics` | `dashboard.listen`, `metrics.listen` |
  | `retention` | `storage`. `raw_ip_days`, `events_days` and `summaries_days` are `keep_raw_ips`, `keep_events` and `keep_summaries` (`14d`), `max_size_mb` is `max_size` (`100MiB`) |
  | `audit` | `audit_log`. `keep_days: 365` is `keep 365d`, `stream` is `output stdout` or `output file PATH` |
  | `agent_api`, `integration_api` | the same names |
  | `host_check` | `server_check` |
  | `allowlist` (a list) | `allowlist`, one block `entry ADDRESS` each |
  | `behaviour` | the same name, with one block for each scenario, limit and detector: see "Breaking: one block for each scenario, limit and detector" |
  | `bots` | the same name. `ranges_fetch` is `auto_update` |
  | `geo` | the same name. `db_path` is `database_file`, `database` is `databases`, `refresh_hours: 24` is `auto_update_interval 24h` |
  | `cluster` | the same name. `name` and `name_from_host` are gone, `node_name` counts. `drain.delay_s: 15` and `drain.grace_s: 30` are Caddy's options `shutdown_delay 15s` and `grace_period 30s` |
  | `dashboard`, `export`, `monitoring` | the same name |
  | `mode`, `config_version`, `upstream.site_hosts` | nowhere. If `mode` said `observe`, set each rule repository that must not block to `detect` |

- Before, `schild.yaml`:

  ```yaml
  config_version: 0
  node_name: web-1
  upstream:
    url: "http://127.0.0.1:3000"
  agent_api:
    enabled: false
  rules:
    crs:
      state: detect
  ```

  After, `/etc/schild/Caddyfile`:

  ```caddyfile
  {
  	auto_https off
  	servers {
  		trusted_proxies static 127.0.0.1/32 ::1/128
  	}
  	schild {
  		node_name web-1
  		agent_api off
  		waf {
  			crs {
  				mode detect
  			}
  		}
  	}
  }

  http://:8080 {
  	bind 127.0.0.1
  	schild
  	reverse_proxy 127.0.0.1:3000
  }
  ```

- New: `schild proxy --listen ADDR --upstream URL` runs schild in front of one application without a file, for a trial.
- New: `bots.robots_upstream` says where the `robots.txt` of the websites is read when the backend in the Caddyfile is not the place.
- Every module of the build runs, also when the Caddyfile does not name it. The server check shows its reports without an entry in the config. Before, it needed `host_check: {}`.
- The host commands read the same Caddyfile: `--config`, else `$SCHILD_CONFIG`, else `/etc/schild/Caddyfile`.
- In the Docker quickstarts the file `Caddyfile` takes the place of `schild.yaml`. It sets the `listen` of the dashboard and the agent API to `0.0.0.0` inside the container, and the compose files publish both ports on the loopback of the host.
- The audit log names every setting that changed, those of the modules too, at a start and at a reload.
- Settings changed in the dashboard are kept, except those with a mode that has a new word: see "One word for a mode" below.

### Breaking: one word for a mode

A mode that only detects is called `detect` everywhere: in the Caddyfile, the APIs, the events and `schild.db`. Before, scenarios, limits and detectors called it `observe`. What a rule repository is set to is called `mode` everywhere, no longer `state`. The German dashboard says „Erkennen“ for it, for scenarios, limits and detectors too. „Beobachten“ is only what the whole gateway does in the test profile, or a website that is set to observe.

- **Breaking:** the modes of the scenarios, rate limits and preset limits are `off`, `detect` and `block`, those of the detectors too: their `respond` is `block`. A Caddyfile and an API call with `observe` are refused.
- **Breaking:** the events of scenarios, rate limits and detectors have `detect` in `mode`, `action` and `would_action`. The reason `scenario_observe` is `scenario_detect`, and `observe_followed_by_2xx` is `detect_followed_by_2xx`.
- **Breaking:** the rule repositories in both APIs have `mode`, `config_mode`, `mode_source`, `mode_set_at` and `mode_set_by` in place of `state`, `config_state`, `state_source`, `state_set_at` and `state_set_by`. A change sends `mode` or `reset_mode`. A call with `state` or `reset_state` is refused.
- **Breaking:** `interval_s` of the CrowdSec Hub is `auto_update_interval_s` in both APIs. The Caddyfile has it as `auto_update_interval 1h`.
- **Breaking:** the event of a switched repository has `mode_source`, the status of a website `crs_mode`, and the annotation of a switched repository `enforcement_mode_from` and `enforcement_mode_to`. The audit log names the field `mode`.
- **Breaking:** changes of the rule repositories made in the dashboard or by an agent before the update are not applied, the paranoia level and the threshold of the CRS included: `schild.db` holds them with `state`. The Caddyfile and the defaults count until they are set again. Update all gateways of a cluster: a gateway of an earlier release and one of this release refuse each other's settings where the words differ.
- **Breaking:** nothing translates what `schild.db` holds. Changes of scenarios, preset limits and detectors made in the dashboard with `observe` among them are not applied, and neither are the rate limits of the dashboard when one of them has `observe`. The Caddyfile and the defaults count then. The log and the dashboard say so: set them again in the dashboard.

### Breaking: names as in Caddy

```caddyfile
schild {
	health 10.0.0.2:8081
	allowlist {
		entry 203.0.113.42 {
			label Office
			level no_block
			expires never
		}
	}
	audit_log {
		output file /var/log/schild/audit.jsonl
	}
	bots {
		auto_update off
	}
	geo {
		provider ipinfo
		databases ipinfo_lite
		auto_update_interval 24h
	}
}
```

- **Breaking:** `health_listen` is `health`.
- **Breaking:** an own address is `entry <address>`, with an IP address, a network or a host name, before `entries` with `ip`, `cidr` or `host`.
- **Breaking:** `audit_log.stream` is `audit_log.output`, with `stdout` or `file <path>` as in a log of Caddy.
- **Breaking:** `geo.db_path` is `database_file`, and `geo.database` is `databases`.
- **Breaking:** `bots.ranges_fetch` is `auto_update`, also in the overview of the bots in both APIs.

### Breaking: four modules have new names

| Before | Now |
| --- | --- |
| `agentapi` | `agent_api` |
| `integrationapi` | `integration_api` |
| `servercheck` | `server_check` |
| `hot_path` | `limits` |

- **Breaking:** the blocks in `schild { … }` and the IDs of the Caddy modules (`schild.agent_api`) have these names, and so has the list `modules` of the dashboard API. Programs that import the Go packages find them in `feature/agent_api`, `feature/integration_api` and `feature/server_check`. The package of the limits is still `feature/hot_path`, because it is the way of a request as well.

### Breaking: the WAF of one website is called `waf`

```caddyfile
shop.example {
	schild {
		waf {
			crs detect
		}
	}
	reverse_proxy app:3000
}
```

- **Breaking:** in the `schild` of a site block `rules` is now `waf`, like the block of the global option. The JSON of the handler has the same name.

### Breaking: a cluster takes the name and the times from the gateway and from Caddy

```caddyfile
{
	shutdown_delay 15s
	grace_period 30s
	schild {
		cluster 10.0.0.2:8790 {
			secret_file /etc/schild/cluster.secret
			peers 10.0.0.1:8790 10.0.0.2:8790
		}
	}
}
```

- **Breaking:** `cluster.name` and `cluster.name_from_host` are gone. A gateway is called by its `node_name`, and without one by the first part of its host name. If one file with a `node_name` lies on every server, remove that line.
- **Breaking:** `cluster.drain` is gone. How long a gateway serves on for the balancer is Caddy's `shutdown_delay` (15 s unless set), and how long running requests may take is `grace_period` (30 s unless set). Caddy reads a `0` as not set; `1ms` is no delay. A reload does not wait, and a changed `shutdown_delay` needs no restart.

### Breaking: one block for each scenario, limit and detector

```caddyfile
behaviour {
	preset_limits_mode detect
	preset_limit preset-wordpress-login block
	scenario login_bruteforce {
		mode block
		count 10
		window 1m
	}
	rate_limit suche {
		route /suche
		limit 5
		window 1m
		mode block
		website shop.example
	}
	distributed {
		learning 14d
		detector route_wave {
			mode block
			count 50
		}
		route_tighten {
			duration 20m
			max_duration 2h
		}
		account_slowdown {
			start 5s
			max 1m
		}
		ja4_header X-JA4
	}
}
```

- **Breaking:** the thresholds stand in the block of their scenario or detector. The blocks `thresholds`, `responses` and `fingerprint` are gone.
- **Breaking:** the window of a rate limit is `window` in the Caddyfile, in any spelling of a length (`60s`, `1m`, `1h30m`), up to a day. In the dashboard API, the events, the audit log and `schild.db` it is the number `window_s`, before `per` (`1m`) and `per_s`.
- **Breaking:** a rate limit names its website in `website`, before `site`, and a limit for all paths needs `confirm_website_wide`, before `confirm_site_wide`. That holds in the Caddyfile and in the dashboard API.
- **Breaking:** a detector that acts has the mode `block`, before `respond`: in the Caddyfile, the APIs and the events. What it does stays the same.
- **Breaking:** the mode `challenge` of a scenario is refused. It was read as `detect` before.
- **Breaking:** rate limits made in the dashboard before the update are not applied, and neither are changes of scenarios, preset limits and detectors when a detector is set to `respond`. The log and the dashboard say so: set them again in the dashboard.

### Breaking: one word for how long data is kept

- **Breaking:** both APIs have the section `storage` in place of `retention` in the settings, with `keep_raw_ips_days`, `keep_events_days`, `keep_summaries_days` and `max_size_mb`. The first three were `raw_ip_days`, `events_days` and `summaries_days`. In the status of the agent API `monitoring.keep.ten_minute_days` is `ten_minutes_days`. The audit log names the setting `storage` and its fields `/storage/keep_events_days`.
- **Breaking:** days that were changed in the dashboard before the update are not applied: `schild.db` holds them with the old words. The defaults count, 14 days for addresses and events. Set shorter or longer times again in the dashboard or in the Caddyfile.

### Breaking: websites added over `/api/v0/routes`

- **Breaking:** these websites are stored in `schild.db`. The files `routes.json` and `routes-handover.json` in the data directory are not read any more, and nothing is taken over from them. Set each website again with `PUT /api/v0/routes/{id}` after the update, then delete the two files.

### Breaking: Caddy plugin (`gateway/caddyplugin`)

- **Breaking:** build it with `xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard` (all modules) or `xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/waf` (minimal WAF profile: `schild.limits`, `schild.storage`, `schild.waf`, combinable with individual `feature/<name>/caddymodule` modules). The old path without `/standard` or `/waf` is the core alone, without the parts that are modules now: the rules (WAF), behaviour rules with rate limits and blocks, access lock and maintenance mode, allowlist, crawler control, bot catalogue, browser check, geo, export, server check, websites added while the gateway runs, traffic and server monitoring with the request list, the integration API, the agent API, the dashboard and the group of gateways (cluster).
- **Breaking:** a build without a module does not have what the module does, and schild does not check for it. Only `schild.limits`, the way of a request, and `schild.storage`, which keeps `schild.db`, are required: without them schild does not start and names what is missing. Without `schild.waf` nothing inspects the requests, and without `schild.accesslock` a stored lock is not enforced. The build with `/standard` has all modules, and they all run. Settings for a module that is not in the build are refused, and the module is named.
- **Breaking:** the settings stand in the global option `schild` of the Caddyfile. The option `config` of the directive is gone.
- **Breaking:** behind a proxy, `servers` needs `trusted_proxies_strict` next to `trusted_proxies`. Without it schild counts the proxy as the client. The connections of a proxy count against the limits of one client too: raise `limits.connections` when that is too low.
- **Breaking:** the plugin logs through the `log` options of the Caddyfile. `SCHILD_LOG_LEVEL` and `SCHILD_LOG_FORMAT` have no effect there.
- **Breaking:** `caddy reload` takes changed settings over into the running instance. Before, it started a new one. A change of a setting that only a start reads — or a config that tries to change the active module set in place — is refused and named: restart Caddy to apply it.
- Per-site `waf` overrides (`schild { waf { crs detect } }`) now work in own Caddyfiles without `--adapter schild` too; conflicting `waf` blocks for the same website and enabling a globally `off` repository are refused.
- **Breaking:** `caddy reload` is refused while an access lock or the maintenance mode is on. The plugin cannot tell whether the new Caddyfile still serves the website with it. End the lock first, then reload.
- The host commands of schild reach the plugin through Caddy's admin API on a unix socket (`admin unix//path/admin.sock|0600`). On a network port, Caddy's default, they are refused.
- A Caddy with a module has the commands of that module too, for example `caddy lock` or `caddy allow`: `allow`, `token`, `portal`, `lock`, `rules`, `dashboard`, `firewall`, `cluster`, `check` and `geo-fixture`. A build without the module does not have them. The binary `schild` has all of them, as before.

### Operation

- New page "Was gilt wo" in the dashboard (`schild.settings_introspection`): every setting with its value and whether it comes from the Caddyfile, the dashboard or the default. In a cluster it compares all gateways, the differences first. A switch says on which gateway it has no effect because the Caddyfile there sets the value. For this the gateways send each other their settings, without what could be a secret (RFC-0182).
- Cluster: the hint about a different configuration also comes when only the websites or the options of Caddy differ.
- `schild.db` goes to schema version 6 at the first start, with a backup. From this version on the tables of each module have a version of their own. A build without a module leaves its tables alone.
- Fixed: in a cluster a deleted account came back when another gateway, cut off at that time, changed it after the deletion. Accounts and agent tokens now stay deleted. An account created again under the same name counts as a new one. Until all gateways are updated, the deletion holds once an updated gateway has seen it.
- Fixed: a session of a deleted user is refused, also when it reaches the gateway after the deletion.
- Cluster: the gateways may have different modules. A gateway keeps what the group shares for a module it lacks and hands it on. When the module comes back, it takes the state of the group first, so a deleted account does not return. The dashboard names a missing module when two gateways have the same version.
- A build of your own without `schild.waf` in a cluster still answers every request with 503 while the cluster has rules switched on in the dashboard. It now knows that after a restart too, when it reaches no other gateway, and its log names the reason.
- `schild ingress validate` warns about an empty or unreadable API token of a DNS provider, as `schild run` does. Before, it refused the Caddyfile. The warning also comes with `--adapt-only`.
- The refusal of `acme_server` and the check of the DNS token lie in the new module `schild.certificates`. It is in every released binary and image and in `caddyplugin/standard`. A build of your own without it does neither.
- `schild ingress validate` no longer prints a logrotate rule for a log with `roll_disabled`. It still warns, and `schild check` proposes the rule (`logs.logrotate_config`).
- `schild reload` takes changes of the Caddyfile over without a restart. Counters, database and dashboard keep running. A reload that fails changes nothing. With the shipped systemd unit `systemctl reload schild` does the same.
- A reload takes over the websites, the trusted proxies, live WAF repository `mode` transitions between `detect` and `block` (`waf.<repo>.mode`), and the settings of most modules. These need a restart and are refused by name: `node_name`, `data_dir`, `profile`, `health`, the modules `cluster` and `monitoring`, other `waf` settings (paranoia level, threshold, or switching a repository across effective `off`), the limits of `limits`, `audit_log.output`, and `keep_raw_ips` and `keep_events` of `storage.retention`. Which modules run is fixed too.
- `schild preflight` warns when the unix admin socket path (`<data_dir>/caddy-admin.sock`) exceeds the OS socket path limit.
- `schild allow --help` prints the full command usage syntax.
- Live streams of the dashboard and the agent API end with a reload, and their clients connect again.
- `schild reload` refuses a Caddyfile that takes a website with an access lock or the maintenance mode away. A listen address in the Caddyfile may change with it, without a restart.
- An open WebSocket stays open for 5 minutes after a reload. Before, every reload ended it, also one that a website set over `/api/v0/routes` caused. A `stream_close_delay` of your own in a `reverse_proxy` wins. `/metrics` counts open WebSockets by website: `schild_streams_open`, `schild_streams_on_replaced_config` and `schild_streams_ended_by_reload_total`.
- A stop ends after 30 seconds at the latest, also outside a cluster. Before, a single gateway waited without limit for running requests, such as a long download. A `grace_period` of your own in the Caddyfile wins. After a reload, requests over HTTP/3 have the same time to finish.
- A website on an address that schild opens for itself (dashboard, metrics, health, agent API, integration API, cluster) is refused at start, reload and `schild validate`, and the error names both. Before, the start ended with "address already in use".
- Fixed: after the first website set over `/api/v0/routes`, a change of the Caddyfile was not served any more, and `schild reload` reported success. A start and a reload now always read the Caddyfile and add these websites to it, without a moment in which they are not served.
- Fixed: when the own IPs or the blocks of the websites could not be read from the database, the next entry added over the integration API could have replaced all others.
- Fixed: a gateway without the server check took the accepted findings of the server check away from the other gateways of its group.
- The dashboard API answers `GET` and `PUT /agent-api` with `source` in place of `state_source`. Several schemas of the dashboard and the integration API have new names; their fields are the same.
- The docs write the flags of all commands with two dashes. The host commands still take one.
- `schild_export_dropped_total` no longer counts records that JetStream had confirmed before the rest of their batch failed. They are in `schild_export_sent_total`.

### Fixed

- WAF: the CRS rule list, counts and `rules_per_level` now omit response-phase rules (`950000+`), which never run because Schild inspects requests only (`162`/`246`/`280`/`289` rules at paranoia levels 1–4). Existing `disabled_rules` entries for response rules remain valid.
- Behaviour: known scanner paths (`.env`, `.git/`, `wp-config.php.bak`, `phpmyadmin`, `/vendor/phpunit`, …) stopped by the WAF now still count toward `path_probing`.
- Cluster: kept the agent API listener open while its `enabled` switch arrives from another node (#171), and bounded block-decode preallocation in cluster replication (`encodeBlock`).
- A reload that a module refuses at the last moment keeps the Caddyfile that runs. Before, the gateway took over the websites of the refused one.
- The agent API names a block a person set in the dashboard `dashboard`. It named it `behaviour:dashboard`, and `?source=dashboard` found nothing.
- The dry run of a rate limit in the dashboard refuses a period such as `90s`, as the config and the API contract do.
- When the time of the first start cannot be read at a start, it stays as noted. Before, the start noted itself, and the learning time of the block behaviour began again.
- Integration API: `releaseBlock` answers `400` for an incident number that cannot exist, for example with a wrong character. It answered `404`, as for an unknown one.
- A change of the list of rate limits moves no counts to another limit. They lie under the limit now, not under its position.
- Export over OTLP: the event of a blocked request, client or rate limit has the severity WARN. It had INFO.
- Export over NATS: a record that counts as dropped while the connection is down no longer arrives later. After a short outage fewer records arrive, and the numbers are right.
- Export: a NATS server that takes the connection and does not answer no longer keeps the last records from being counted as dropped when the gateway stops or reloads.
- Export over OTLP: records the server rejects in an answer with status 200 (`partialSuccess`) count as dropped. They counted as sent.
- Export with `ip_mode: none`: the text of the event `schild.access.prefix_locked.v1` no longer names the locked network. The event itself has it in its own field.
- Export: records that are queued when the gateway stops before the export started count as dropped.

### Upgrade

- From `0.1.0-alpha.17`: with the package or the image and no start command of your own, update as usual. With the binary, install the new `schild.service` together with it: the old unit starts schild with a call that this version refuses.
- Write `/etc/schild/Caddyfile` before the restart, see "Breaking: `schild.yaml` is gone". Without it schild does not start.
- Check the settings you changed in the dashboard after the update: the rule repositories, scenarios, limits and detectors, and how long data is kept. Changes stored with the old words no longer apply. The Caddyfile and the defaults count until you save them again.
- In a cluster, update all servers directly one after the other, and change nothing in the dashboard meanwhile: a server of an earlier release and one of this release refuse each other's settings where the words differ. Check the settings afterwards. Where a server still shows an old value, save that setting again on this server.
- If you wrote your own systemd unit, drop-in with `ExecStart`, container command or `command:` in a compose file, change `-config` to `--config`, and `-data` and `-check` as above, before the restart.
- If `<data>/ingress/sent.caddyfile` exists, compare it with your Caddyfile before the update. When it holds other websites or settings, the new version does not start and names both files. Take what you need into your Caddyfile and delete the copy. A copy that only adds the websites of `/api/v0/routes` is removed at the start, and these websites have to be set again.
- If a program reads the log, change it to stderr and the new keys.
- The steps are in [docs/gateway/02-betrieb.md](docs/gateway/02-betrieb.md#von-010-alpha17-oder-älter-aktualisieren) (German).

## 0.1.0-alpha.17

A feature and hardening release for the Schild Gateway. Schild can now be embedded into custom Caddy builds via `xcaddy`, streams local events and optional request records directly to OTLP/HTTP or NATS, and exposes a live SSE event stream and active-blocks endpoint on the agent API. The internal gateway codebase was refactored into explicit hot-path, management, and feature layers with automated quality ratchets, and both the embedded DB-IP GeoIP pin and Go dependencies were updated.

### Features

- **xcaddy plugin support (`gateway/caddyplugin`, #160):** Schild Gateway can now be built into custom Caddy binaries using `xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin` and configured per site block via the `schild` Caddyfile directive (`config <path>`). Shared gateway instances use Caddy's `UsagePool` with atomic reload and rollback semantics. Hetzner DNS registration was decoupled from the plugin package into `cmd/schild` so custom `xcaddy` builds can choose their own DNS providers without module conflicts.
- **Event and request export via OTLP/HTTP and NATS (RFC-0145, #145):** Optional `export:` configuration in `schild.yaml` (off by default) streams local security events (`streams.events`) and optional request records (`streams.requests`) behind bounded non-blocking in-memory queues to OTLP/HTTP endpoints (VictoriaLogs, Grafana Loki, OpenTelemetry Collector) or NATS / JetStream. Supports file-based credentials (`0600`), configurable `ip_mode` (`truncated`, `full`, `none`), and Prometheus export metrics (`schild_export_sent_total`, `schild_export_dropped_total`, `schild_export_errors_total`, `schild_export_queue_len`).
- **Agent API live SSE stream and active blocks (#144):** Adds `GET /agent/v0/events/stream` (Server-Sent Events with `Last-Event-ID` resume, token expiry/revocation enforcement, and non-blocking event-bus fan-out), `GET /agent/v0/blocks` (active blocks list with pseudonymized/network output), and extended event filters (`net_class`, `min_score`).

### Security and hardening

- **Request-export redaction parity (#167):** `FromRequestEntry` applies `redact.Path`, `redact.UserAgent`, and host normalization before shipping request records to OTLP/NATS, matching local ring storage and event exports so e-mails, JWTs, and long random tokens in path segments are masked as `[redacted]` while normal paths stay intact.
- **OTLP redirect refusal (#167):** The OTLP HTTP client refuses redirects (`http.ErrUseLastResponse`) so 3xx responses cannot forward custom headers (such as `X-Api-Key` or `AccountID`) or payloads to another host.
- **`listen.metrics` unspecified-address guard (#167):** Binding `listen.metrics` to `0.0.0.0`, `[::]`, or `:port` now requires `SCHILD_METRICS_ANY_INTERFACE=1` (matching `listen.dashboard` and `agent_api.listen`, ADR-0007) in standalone mode, Caddy plugin sessions, and `ValidateCaddySite`, with a startup warning when `listen.metrics` is non-loopback.
- **Bounded config read in `caddyplugin` (#167):** `loadInstance` caps config file reads at `contract.MaxConfigBytes` before YAML decoding.

### Architecture, docs, and dependencies

- **Layered gateway architecture (#155, #158, #159):** Separated `gateway/internal/` into explicit `hotpath/`, `management/`, `features/`, and `platform/` packages with automated architecture and code-quality ratchets (`0` large files >700 LOC, `0` large functions >150 LOC, `0` functions >25 cyclomatic complexity).
- **Engineering specs & `/developers` portal (#154, #156, #157):** Introduced the 3-pillar specification structure (`specs/features/`, `specs/adr/`, `specs/rfcs/`), static `/specs` and `/developers` pages, and moved live release tracking to GitHub Milestones.
- **GeoIP and dependencies (#150, #152, #165):** Updated embedded DB-IP Lite pin in `gateway/Dockerfile` from `2026-11` to `2026-12`; bumped `coraza-caddy` to `2.7.0`, `modernc.org/sqlite` to `1.64.0`, `go.etcd.io/bbolt` to `1.5.1`, `github.com/miekg/dns` to `1.1.74`, `golang.org/x/{crypto,net,sys,text,term}`, GitHub Actions, and dashboard/site npm packages.

### Upgrade

- From `0.1.0-alpha.16`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. No migration is needed.
- If your `schild.yaml` binds `listen.metrics` to `0.0.0.0`, `[::]`, or `:port` (instead of `127.0.0.1:9101` or a specific VPN IP), bind it to a specific interface or set `SCHILD_METRICS_ANY_INTERFACE=1` before restarting.

## 0.1.0-alpha.16

A release for clusters of gateways. Shared settings, rule exceptions and routes of the route API now end the same on every gateway, also when two gateways change them at the same moment or a gateway stops in the middle of a change. Two independent reviews and tests on three machines led to these fixes. One change breaks clients: a rule exception has a new `id` in the three APIs. Read "Upgrade" before you upgrade a cluster.

### Breaking: the id of a rule exception

- **Breaking:** a rule exception has a new `id`, and the three APIs address it by that id. The `id` was a number from 1900000 to 1999999. It is now a text of 64 hex digits, the same on every gateway of a cluster. This applies to the agent API (`listAgentExceptions`, `createAgentException`, `removeAgentException`), the dashboard API and the integration API. The paths keep their shape, for example `/exceptions/{id}/remove`. A number in the path answers 404.
  - The bounds of 256 exceptions and 4096 rules are checked by each gateway when it takes a request. Gateways of a cluster that take requests at the same moment can together go one above a bound per gateway.
  - The removal of an exception with more than 16 rules writes several events, each with at most 16 rules.
  - A client that passes `id` on as it reads it needs no change. A client that reads `id` as a number, or stored ids, must change.
  - The number of the WAF rule is the new field `rule_number` in the agent API and the dashboard API. It is for reading a log of that gateway. Each gateway of a cluster numbers its rules itself, so the number of one exception differs between gateways. No call takes it.
  - An exception is one field of one page of one website for one rule repository. A request for a field that has an exception adds its rules to that exception. Before, it made a second exception. A request still names at most 16 rules. More rules for one field arrive as several requests and are one exception.
  - The new field `grants` names for every rule who set it, why and when. `reason`, `set_by` and `created` of the exception are those of its oldest rule.
  - Integration API: `removeException` takes out the rules that were set through the API. Rules the operator set for the same field stay.
  - Events `schild.rule.exception_set.v1` and `schild.rule.exception_removed.v1` name the exception in `exception_id`. Their `id` stays the rule number. The audit log names the exception by its id. Entries from before the upgrade name the number.

### Cluster of gateways

- Cluster: in a new group one gateway writes all first entries of the browser check. A gateway that took the keys of the group before the empty list of website policies arrived published its own empty list. The values were equal, so no setting was lost, but the group held records of two writers.
- Cluster: a gateway keeps its website policies of the browser check when an empty list of policies arrives from another gateway. Before, the empty list replaced them. A gateway that ran alone with policies and then formed a new group with a new gateway lost them when the new gateway handed over the first entries. No log line said so. The first policy set in a group did not reach the other gateways either. The removal of the empty list took the new policy with it there. The crawler rules and the access lock store their website policies with the same code, so the fix covers them too.
- Cluster: after the last website policy of a group is removed, every gateway stores the same empty list of policies. Before, the gateway that took the removal stored no list. The two gateways then reported different states until the repair ran, 30 seconds or more later. This applies to the browser check and to the access protections.
- Cluster: a gateway publishes only the entries that changed on it. Before, a gateway compared the stored bytes of an entry. Each change of one website policy made the gateways publish the other policies of the same list again, as new records with a new time. Such a record could win against a change that another gateway made at the same moment. In a test, two gateways removed the policies of two websites at the same moment, and one policy came back on both. This applies to the crawler policies, the access protections, the browser check and to settings that have no handler of their own.
- Cluster: an upgrade from 0.1.0-alpha.15 keeps a change that a gateway made and had not sent yet. The old version noted each shared entry as a hash of its bytes. This version compares what an entry says. After the upgrade a record that repeated the last shared value looked new and replaced the change. A gateway now converts its old notes at the start, before it takes records. When it cannot tell whether its own value or the value of the group is later, it takes the value of the group and keeps its own in `cluster.db` (table `replaced`). When its own change was the removal of the entry, there is no value to keep. The gateway then writes a warning that names the entry, and adds a row without a value to the same table, named `<thing> <entry> (removed)`. The entry is back on that gateway with the value of the group. Remove it again if it is to go.
- Cluster: a gateway that is set back to 0.1.0-alpha.15 keeps a change it had not sent yet. A gateway notes what it shared in its own form, and next to it in the form 0.1.0-alpha.15 reads. The earlier version then still knows what the gateway shared, and a record that repeats the last shared value does not replace the change. A gateway that ran 0.1.0-alpha.15 in between and is upgraded again goes by the notes of 0.1.0-alpha.15 for every entry that version noted anew. One limit of 0.1.0-alpha.15 stays: it loses the change when the repeated record carries the fields of the entry in another order.
- Cluster: a gateway that received a record and stopped before it applied the record applies it at the next start. Before, the gateway kept its old value until the repair ran. After an upgrade from 0.1.0-alpha.15 it could publish the old value over the newer record.
- Cluster: a gateway compares a key, and a value of another owner that is one piece, by its bytes. Before, it compared every value as JSON. Two keys that read as the same JSON counted as equal, and a change from one to the other did not reach the other gateways. Entries that the gateway cuts out of its own JSON are still compared by what they say.
- Cluster: the removal of one entry of a shared object never replaces the entries next to it. A gateway looks up the record of the object when it takes such a removal. Before, it put that record in also when the record held a plain value and the object still held other entries. Entries inside an object now win against a plain value at the same place, in every order of arrival. The plain value takes effect when the last entry is gone.
- Cluster: a removal that names a place inside a value the group shares as one piece changes nothing. Before, it could remove a part of that value.
- Cluster: a gateway that cannot read the record of an object while it takes the removal of the last entry applies the removal in the next round. Before, it stored no object where the group holds an empty one, until the repair ran.
- Cluster: a gateway that cannot read the record of an entry does not apply the value it noted for that entry. The entry waits for the next round, and the gateway publishes nothing of it meanwhile. Before, the gateway applied the noted value. That value could be older than the value of the group, and the gateway held it until the repair ran.
- Cluster: a gateway that cannot read the records of the group in its first round after a start reads them again in the next round. Before, it did not look again. A record that it had received and not applied before it stopped then waited for the repair.
- Cluster: the same rule exception set on two gateways at the same moment is one exception on both, and no rule of an exception is lost. Before, each gateway picked the number of a new exception itself. Two gateways could pick one number for two exceptions, and one replaced the other. They could also pick two numbers for one exception. It then stood twice, and a removal left one in force. Three ways to pick the number had these faults ([D115](contracts/DECISIONS.md)). The id now comes from the field alone, and the cluster shares every rule of an exception as an entry of its own.
  - Rules that two gateways set for one field at the same moment add up.
  - Two gateways that take different rules out of one exception at the same moment both succeed.
  - A gateway that removes an exception while another sets one more rule for the same field leaves the exception with that rule.
  - The warning about a replaced exception is gone. No gateway replaces an exception any more.
- Cluster: a gateway reads the data of a record more strictly, in every class (`contracts/cluster.md`, section 5). Nothing but white space may stand behind the JSON object, and a field has exactly the name of the contract. Before, the gateway took data with a closing bracket behind the object and field names in any case of their letters. The second reader of the contract, in Python, decided differently in both cases. No gateway writes such data. A gateway of 0.1.0-alpha.6 to 0.1.0-alpha.15 still takes it.

### Routes

- Cluster: two gateways that change the same route at the same moment end with the same route. Before, each gateway could keep the route of the other one for good. This happened when the record of the other gateway arrived after a gateway had stored its own change and before it wrote its record. A call could also load an older set of routes into Caddy after a newer one.
- Cluster: a gateway of a group builds its routes from the records of the group. It does so at its start, with every record it takes, and by a check every second. Before, a gateway that stopped between the storage of a record and the change of its routes kept the old route for good. The same happened when it could not write `routes.json`.
- Cluster: a route call answers success only when the record of the group is stored. When the record cannot be written, the call answers 503 with the code `route_not_stored`. The gateway then loads the routes of before again and keeps nothing to write later. Before, the call answered success and logged a warning, and the route or its removal held on that gateway only.
- Cluster: a gateway that used the route API alone hands over its routes when it gets a group. It does so once it is in step with the group. It writes a route only when the group has no record of that id, a removal included. A record of the group for that id ends the handover of that route. The gateway keeps its own version in `cluster.db` (table `replaced`). A route that cannot be written does not hold up the routes behind it. A former member that comes back with a new cluster directory hands nothing over, as long as it still has its `routes-handover.json`. Without that file it hands over every route of its `routes.json`, also one the group removed while it was away. Keep the two files together, or remove both before a former member joins again.
- Cluster: a route that is removed before the gateway handed it over stays removed. The gateway stores the removal in `cluster.db` before it answers. Such a removal writes no record, so a route that another gateway set with the same id is left alone. When the removal cannot be stored, the call answers 503 and the route stays.
- Cluster: a gateway that was stopped for more than 30 days takes the routes of its group as they are when it starts. Before, it kept a route that the group had removed while it was away. This does not cover a gateway that kept running and was cut off from its group for more than 30 days. It keeps the record of a route that the group removed, and the route is back on every gateway once it reaches the group again. Nothing compares the route records of two gateways. Restart such a gateway before it reaches its group again.
- Cluster: two routes with the same host that two gateways set at the same moment no longer stop the loading of routes. Every gateway loads the route with the earlier record and keeps the other one stored. The log names the route that is not loaded. Remove one of the two routes or give one of them other hosts. A call that sets a route with a host of another route answers 409.
- Routes: a route call that fails writes nothing and leaves the routes of before in force, with two exceptions that the contract names (`contracts/cluster.md`, section 5, routes). The gateway checks before it loads a route whether it can store the change, and answers 503 without a load when it cannot. When the store fails after that check, the route of the call was in force on that gateway for the time of one failed write and one load. When the gateway then cannot load the routes of before either, the route of the call stays in force, the answer says so, and the gateway tries until the routes of before run. Before, Caddy could also run a new route while the call answered an error, when the gateway could not store the loaded Caddyfile. The call now succeeds in that case, and the next start loads the routes again.
- Routes: the list and the single read of the route API answer 503 while `routes.json` cannot be read. Before, the list answered 200 without routes and the single read answered 404.
- Routes: a route in `routes.json` that does not keep the limits of this version stays in the file. An older version took an upstream over 256 bytes. The gateway does not load such a route and names it in its log at every start. Set the route again within the limits with the route API, or remove it with the route API. Before, the gateway left the route out with a warning and dropped it from the file with the next write. Look at `routes.json` of every gateway before the upgrade.
- Routes: the gateway checks the limits of the API schema before it loads a route. An upstream has at most 256 bytes. Before, a longer upstream was loaded into Caddy.
- Routes: the form of an upstream is a written rule. An upstream is `http://` or `https://`, then a host name of letters, digits, `.`, `_` and `-` or an IPv6 address in brackets, then an optional port. Before, the gateway took what the URL parser of Go took, for example a host name with other characters. The route API answers 400 for an upstream that does not keep the rule.
- Cluster: a gateway checks every route record against the rules of the contract (`contracts/cluster.md`, section 4a). It refuses a removal with data, a removal whose end is not 29 to 31 days after its own time, a route with an end, an upstream over 256 bytes and a route over 32 KiB. A gateway of 0.1.0-alpha.9 to 0.1.0-alpha.15 takes such records. In a group with both versions, set routes that keep the limits of the API schema, and keep the clocks of the gateways right.
- Cluster: the removal of a route ends 30 days after the time of its own record. Before, a gateway counted the 30 days from its wall clock. After a wall clock was set back by more than a day, the two times were too far apart.
- Routes: a route change keeps a Caddyfile that was sent with `schild ingress load`. Before, the gateway put the routes behind `ingress.caddyfile`, and the websites of the sent Caddyfile were gone. After `schild ingress load` or `schild ingress reload -file` the gateway loads its routes again within a second. A change of `ingress.caddyfile` now comes into force with `schild ingress reload -file` and no longer with the next route change. The gateway puts its routes behind the Caddyfile that runs, also when it could not store that Caddyfile. It reads that Caddyfile and loads the new one in one step, so a Caddyfile that is sent at the same moment is not replaced by an older one. The gateway marks its route blocks with a header line that carries their SHA-256. Text that only looks like a route block stays in the Caddyfile. A sent Caddyfile of 0.1.0-alpha.9 to 0.1.0-alpha.15 holds route blocks without that header. The gateway replaces them when they are the routes it holds. Otherwise it keeps them, says so in its log, and you send the Caddyfile without them.
- Routes: records that arrive in a steady stream delay the loading of routes by one second at most. Before, each record delayed it by another 150 ms.

### Operation

- Fixed: `schild init` failed on a host whose name YAML reads as a number or a word of its own, such as `845393217012`, `1e5`, `on` or `null`. It wrote `node_name` without quotes and then refused its own starter config. The name is in quotes now. Present since `0.1.0-alpha.1`.
- Fixed: the event stream of the lab and the relay could leave a connection blocked for good. This happened when an event was published, or the service shut down, in the moment a client connected and had earlier events to receive. That client got no events until it connected again, and a shutdown waited for the blocked connection until its time limit. The stream now serves the client and ends on shutdown.

### Tests and internals

- Tests: group tests on two gateways set, change and remove entries of these shared settings: rule exceptions, rate limits, the allowlist and the blocks of a website, access protections, crawler policies, the browser check, the settings overlay, portal keys, the allowlist, rule decisions, agent tokens and released senders. The settings overlay, the portal keys and the allowlist go down to the last entry. The tests do not cover every shared setting and not every step of each. Not covered are, among others: who set the state of a rule repository, the removal of the last user, session or token, a released sender that expires, and the change of the pseudonym key while the agent API runs.
- Tests: `scripts/mixed-version-test.sh` runs a gateway of 0.1.0-alpha.15 and a gateway of the checkout in one group, as two processes. It checks three cases. An upgrade keeps a change the upgraded gateway had not sent. A gateway set back to 0.1.0-alpha.15 keeps such a change too. The first website policy, set while the two gateways ran different versions, holds on both after the second gateway is upgraded. `go test` skips these tests when no binary of the earlier release is given.
- Tests: group tests set, change and remove routes on two gateways, also at the same moment. They cover a gateway with routes that forms or joins a group, a failed record, a restart before and after each stored step, a route removed before its handover with a stop after each stored step, a gateway that was away too long, and two routes with one host. The test of records that arrive in a steady stream runs on a clock of its own and no longer skips on a slow machine. Most tests replace the load into Caddy, because a test process runs one Caddy. Eleven tests load into a real Caddy.

### Upgrade

- From `0.1.0-alpha.15`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change. A gateway converts its stored exceptions and its notes of shared entries at the first start.
- Before the upgrade, look at `routes.json` of every gateway that uses the route API. A route with an upstream over 256 bytes, or with a host name of other characters than letters, digits, `.`, `_` and `-`, is not loaded by this version. Set such a route again within the limits.
- A client of the agent API, the dashboard API or the integration API that reads the `id` of a rule exception as a number, or that stored such ids, has to change ("Breaking" above).
- Upgrade from 0.1.0-alpha.15 in a cluster: upgrade one gateway after the other, and change no settings while the gateways run different versions. A gateway of 0.1.0-alpha.15 does not take the first website policy of a cluster (browser check, access protection, crawler rules), and the new version on another gateway cannot change that. After the last gateway is upgraded, compare the website policies on each gateway. The same holds for a return to 0.1.0-alpha.15: the old version starts on the same data directory, and its faults are back.
- **Upgrade from 0.1.0-alpha.15 or earlier with rule exceptions.** A gateway takes over its exceptions at the first start with this version. You do nothing for it.
  - Every exception stays in force. Two exceptions for one field become one with the rules of both. An exception keeps the number of its rule on that gateway.
  - In a cluster, upgrade every gateway before you set or remove an exception. A gateway of the earlier version and a gateway of this version do not share exceptions. Each one goes on with the exceptions it holds. `schild cluster status` can report different settings until the last gateway runs this version.
  - An exception that you set on a gateway of the earlier version in that time reaches the others when that gateway is upgraded. An exception that you remove on an upgraded gateway in that time comes back when a gateway that still holds it is upgraded. Remove it again.
  - The store keeps the exceptions of the earlier version (key `rule_exceptions_v2`) as they were at the upgrade. A gateway that you set back to the earlier version runs with those. Changes made after the upgrade are not in them.

## 0.1.0-alpha.15

A maintenance release: security updates of Go, a fix for rules in a cluster and a live view that resumes from the store. No new function, no change of `schild.yaml`, no migration.

### Security updates

- Go `1.27.5`, `golang.org/x/net` `v0.64.0` and `golang.org/x/crypto` `v0.60.0` (#129). Go `1.27.5` fixes six vulnerabilities in `net/http`, HTTP/2, `mime/multipart` and `encoding/json` that `govulncheck` reported in code the gateway calls.
- Known and accepted until 2027-02-20: four findings in go-jose v3, which comes in through the PKI modules of Caddy and has no fixed release. The flawed code is reached only by `acme_server`, and schild refuses `acme_server` in a Caddyfile.

### Cluster of gateways

- Fixed: a gateway that could not build its rules after a change on another gateway kept the old rules, while its settings and its dashboard showed the new state. A test with two gateways showed this for 60 seconds after the database worked again. The gateway now tries again in its sync loop until the running rules match the stored settings.
- Fixed: `schild_baseline_protection_active` followed the settings. It now follows the CRS that runs.
- Fixed: an event that a gateway received a second time from another gateway was announced to the live view again, with the sequence number of another event. Only events that were stored are announced now, and only after the commit.

### Dashboard

- Fixed: after an interruption the live view of the events loaded at most 1,000 missed events and lost the ones after them. It now reads every missed event from the store, in pages, and then goes on live. The live view reads from the store in general, so a slow browser no longer loses its connection when many events arrive.
- Changed: the live view uses the filters of the history. `path` and `q` match ASCII letters in either case, as the history always did; before, the live view compared them exactly. The contract says so now.
- Cost: an event sent to one open live view takes about 16 µs of CPU, against about 6 µs before. With a few open dashboards the difference does not show. Nothing limits the number of open live views.

### Operation

- Fixed: an allowlist entry that was stored while the gateway loaded its allowlist did not take effect until the next change of the allowlist or a restart (#131). The gateway read the version of the allowlist after its entries, so it held the version of the new entry without the entry. It reads the version first now, and one load runs at a time.
- Fixed: when the hourly statistics could not be written, the counts of that interval were lost. The gateway keeps one failed interval and writes it with the next one. `schild_summary_counts_dropped_total` counts the requests of an interval it gives up.
- Fixed: `/readyz` on the metrics listener answered `ok` with status 503 while the gateway was out of service. It answers `not ready` now, as the other listeners do. The status code is the same as before.
- Fixed: a store that could not be read made a single gateway write over the notes of its tasks (the rotation of the keys of the browser check). Notes that cannot be decoded are kept as a copy under `jobs_local_v1_unreadable` and start again.

### Tests and internals

- The security workflow accepts a `govulncheck` finding only when `osv-scanner.toml` of the module lists it with a reason and an end date (`scripts/govulncheck.py`). One list holds the accepted findings of both scanners.

### Upgrade

- From `0.1.0-alpha.14`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change, and the databases stay as they are.
- A health check that compares the text of `/readyz` on the metrics listener (`listen.metrics`) with `ok` at status 503 has to expect `not ready`. A check that reads the status code needs no change.
- A live filter on `path` or `q` now matches ASCII letters in either case, so it can show more events than before.

## 0.1.0-alpha.14

### Integration API and agent API

- Fixed: a release of a block through the integration API (`blocks:release`) writes the lift and its audit entry in one transaction, before the block ends. Before, the block ended first and an error of the audit entry was dropped (#124).
- Fixed: in a cluster, the gateway that releases a block notes the lift for the group. Before, the other gateways did not learn of the release. No test runs this path in a cluster yet.
- Fixed: the guard "automatic blocks only" of the release never matched, because it compared the reason text of the incident with the source names. It now reads the decision sources of the incident and of the running block. The guard is a second line: a block set through the dashboard or the agent API has an event without a website, so the release answered `404` before the guard, in earlier versions too.
- Changed: a release no longer writes its reason into the allowlist reference of the incident. The reason is in the audit entry, and the entry names the incident.
- Fixed: the agent API writes a change of a portal key (website rights, reset of the rights, `data_from`) and its audit entry in one transaction. Before, an error of the audit entry was dropped, so a change could stand without an entry. When the entry cannot be written, the call answers `500` and the change is not made.
- Known limit: two releases of one incident at the same time can both write a `block.lift` entry.

### Cluster of gateways

- Fixed: `cluster_config_drift` showed when the dashboard (`dashboard.enabled`), `agent_api`, `integration_api` or `host_check` was on at one gateway of a cluster only (#121). The config checksum the gateways compare now leaves out what differs per gateway by design: `node_name`, `dashboard`, `agent_api`, `integration_api`, `host_check`, `listen.{dashboard,metrics,health}`, `cluster.{name,name_from_host,listen,advertise,allow_public_listen}`, `storage.path` and `monitoring.{mounts,interfaces}`. Everything that decides about protection and traffic is compared as before.

### Dependencies

- OWASP CRS `4.31.0` and `modernc.org/sqlite` `1.63.0` (#117). CRS `4.31.0` reads `tx.allowed_methods` as tokens between pipes. The gateway sets the list in that form, with the same methods as before.

### Tests and internals

- The rules of cluster blocks are a package of their own, `gateway/internal/blockrules`, without database and network (#123, part of #57). No change of behaviour.
- The timer tests of `gateway/internal/jobs`, `gate` and `hub` run on virtual time with `testing/synctest` (#122, part of #57).
- Tests pin the post-quantum hybrid key exchange `X25519MLKEM768` on the dashboard listener, the integration API and the cluster mesh (#120). Go negotiates it by default, and the tests fail when a change drops it.

### Website

- The website names the current release again. An earlier change had put it back to `0.1.0-alpha.11` and removed the entries of `0.1.0-alpha.12` and `0.1.0-alpha.13` from its changelog.

### Upgrade

- From `0.1.0-alpha.13`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change. In a cluster, update every gateway: while the versions are mixed, the gateways compute different config checksums and can show `cluster_config_drift`.

## 0.1.0-alpha.13

### Dashboard TLS

- New: `dashboard.tls` (`cert_file`, `key_file`) serves TLS 1.3 on `listen.dashboard` using the same certificate loader and defaults as `integration_api.tls` (D114). The files are read at startup; replacing them needs a restart.
- Required when `listen.dashboard` is bound to a non-loopback address (for example a VPN address). Loopback (`127.0.0.1`, `[::1]`, `localhost`) keeps speaking plain HTTP for SSH tunnels (`ssh -L`). Unspecified addresses (`0.0.0.0`, `[::]`) without `dashboard.tls` remain valid in configuration, but at runtime `schild` refuses to open them both inside and outside a container unless `SCHILD_DASHBOARD_ANY_INTERFACE=1` is set (with a startup warning; set it only when the port is unreachable from outside, e.g. published on `127.0.0.1` of the host).
- With TLS active the dashboard session cookie carries `Secure` alongside `HttpOnly` and `SameSite=Strict`, `dashboard.allowed_hosts` (D76) keeps refusing foreign `Host` headers with `403`, `schild preflight` checks `dashboard.tls.cert_file` against the test lab CA, and `schild status` probes and displays the dashboard URL with the matching `http://` or `https://` scheme.
- Updated [docs/gateway/02-betrieb.md](docs/gateway/02-betrieb.md) with a VPN configuration example for `dashboard.tls` and `dashboard.allowed_hosts`.

### Upgrade

- From `0.1.0-alpha.12`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. Configs using loopback (`127.0.0.1:8788`) need no change. If you run the dashboard in a container on `0.0.0.0:8788` without `dashboard.tls`, set `SCHILD_DASHBOARD_ANY_INTERFACE=1` before restarting or take over the updated quickstart Compose file. If `listen.dashboard` is bound to another non-loopback address (such as a VPN IP), add `dashboard.tls` (`cert_file` and `key_file`) before restarting.

## 0.1.0-alpha.12

### Cluster of gateways

- Fixed: every gateway of a cluster that sets `listen.health` showed the notice `cluster_config_drift` and "Grundschutz aktiv, eingeschränkt", although the cluster worked. `listen.health` is bound to the private address of each server, and it was part of the config checksum the gateways compare. `listen.health`, `agent_api.listen` and `integration_api.listen` are left out now, like `listen.dashboard` and `listen.metrics`. Found by the cluster measurement MVP-39.
- Fixed: `schild cluster status` printed "Blocks of the group that run: 0" whatever ran. The line still read the record class `blocks`, which D109 retired. The running gateway now writes how many blocks of the group run, and the command prints that number. While schild does not run, the command prints how many block records the node holds and says so.

### Scenarios

- Fixed: the scenario "Ausprobieren von Zugangsdaten" (`credential_stuffing`) blocked a client after 9 different user names in about half of the cases, and after 11 or 12 in others. The threshold is 10. A client that stopped at 9 names could be blocked for 15 minutes. The scenario counted the names with a small estimating sketch alone, and its estimate for 9 names rounds to 10 whenever no two names share a register. It now counts the first 32 distinct names exactly and uses the estimate only above that. This applies to a single gateway and to a cluster. Found by the cluster measurement MVP-39, run 2.
- For the exact count a gateway keeps 16 bits of the keyed hash of each of these names in memory for one window (10 minutes by default). No name is kept. This amends the decision "Credential stuffing without storing names" (D113).

### Load balancer health listener

- Fixed: `listen.health` answered a health check that starts with a PROXY protocol header with `400`, so the balancer took every gateway for down. A layer 4 balancer that sends the PROXY protocol to its targets can send the header on its health check as well; the Hetzner Cloud load balancer does, with a header of version 1 (captured 2026-12-04 at a service that has the PROXY protocol on). The listener now reads a PROXY header of version 1 or 2 and drops it. It answers with and without the header in the same way and uses the address of the header for nothing. Checked at a Hetzner Cloud load balancer with a development build: both services report the gateways as healthy.
- The cluster guide ([docs/gateway/03-cluster.md](docs/gateway/03-cluster.md)) now describes `listen.health`.

### Upgrade

- From `0.1.0-alpha.11`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change.

## 0.1.0-alpha.11

### Load balancer health listener

- New: optional dedicated readiness listener `listen.health` in `schild.yaml` for gateways behind L4 load balancers (Hetzner LB, AWS NLB, HAProxy, Keepalived) (#104). Omitted by default (disabled).
- Serves only `GET /health` and `GET /readyz` (`200 ok` when ready, `503 not ready` while starting, draining or clock-skewed) and `GET /healthz` (`200 ok`). Every other path, including `/metrics`, answers `404`.
- Validates `listen.health` against collisions with `listen.dashboard`, `listen.metrics`, `listen.proxy`, `agent_api.listen` and `integration_api.listen`, and reports the listener in `schild status` and `schild preflight`.

### Upgrade

- From `0.1.0-alpha.10`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change unless you opt in to `listen.health`.

## 0.1.0-alpha.10

### Integration API for portals

- New: the integration API (MVP-35, first part, #96). The backend of a hoster's or an agency's portal shows a customer what the gateway sees of that customer's website, and lets the customer set rule exceptions for it. schild ships the API and no frontend. Customers do not sign in to schild. The guide is [docs/gateway/04-integration-api.md](docs/gateway/04-integration-api.md).
- The API has a listener of its own, `integration_api.listen` (default `127.0.0.1:8790`), and is off until `integration_api.enabled: true`. It listens on loopback or on a private address. On a private address it needs `integration_api.tls`.
- `schild portal add` creates a portal key on the host for named websites, or for all, with named capabilities: `traffic:read`, `events:read`, `exceptions:write`, `allowlist:write`, `blocks:write`, `blocks:release`, `access:write`, `addresses:full`. `schild portal list`, `revoke`, `website`, `prune` and `data-from` manage keys; the Agent API (`portal:write`) also lists keys without secrets and manages per-website rights and `data_from`. A key is shown once and stored as its SHA-256.
- The portal backend opens a session for one website with the key (`POST /integration/v0/sessions`). A session lives 15 minutes by default, 60 at most, and holds the capabilities it names. It is valid on every gateway of a cluster. It ends with its time, when the portal ends it, and at once when its key is revoked or loses a capability the session holds.
- A session reads the website, a report with numbers, a series, markers and top lists, one list, the last 30 minutes, events, one event and exception suggestions (`GET /events/{event}/exception`). With the matching capabilities it manages rule exceptions (`exceptions:write`), website-scoped own IPs (`allowlist:write`, always `no_block`, IPv4 <= `/24`, IPv6 <= `/48`, max 50), website-scoped manual blocks (`blocks:write`, never in the host firewall, max 50), releases of automatic blocks for incidents of its website (`blocks:release`), access protection and maintenance mode (`access:write`), and reads the changes of its website from the audit log.
- A session reads and changes its own website only. An id of another website answers like an unknown id. A client address is a network and a pseudonym that differs per website; the full address needs `addresses:full` on the key and in the session.
- A portal sets at most 50 exceptions, 50 own IPs and 50 manual blocks per website and 60 changes per hour and website. It removes only entries set through the API. Every change is in the audit log with the key, the session and the actor the portal named.
- The dashboard shows an exception of a portal as "gesetzt über Portal".
- Not in this part: history beyond the monitoring rings, more than 32 tracked websites in reports, and per-website rule/scenario/rate-limit settings (MVP-34).
- Not measured yet by an agent that did not build it.

### Cleanup and stability

- Reconciled the spec registry (`DEVELOPMENT.md`, `tests/specs/`), contracts documentation (`contracts/README.md`, `contracts/DECISIONS.md`, `contracts/conventions.md`, `contracts/vectors/README.md`) and operator guides (`gateway/README.md`, `docs/gateway/02-betrieb.md`, `docs/concept/README.md`) with the current implementation (#101).
- Documented the three `/websites/{website}/human-check` endpoints in `contracts/api/client-dashboard.openapi.yaml`, added round-trip fixtures and regenerated the client dashboard OpenAPI TypeScript schema (#101).
- Hardened the Debian/Ubuntu package test mirror fallback in `gateway/deploy/release/pkgtest/steps.sh` (#101).

### Upgrade

- From `0.1.0-alpha.9`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change.

## 0.1.0-alpha.9

### Browser check and Under Attack

- Fixed: the Content-Security-Policy hash on the "Kurze Prüfung" interstitial page did not match the rendered inline script because `html/template` stripped `//` comments from template text inside `<script>`, causing browsers to block the automatic PoW check (#93, #99, reported by @Pjirlip). The script is now rendered via `template.JS`, and tests verify the SHA-256 hash of the rendered `<script>` block directly against the CSP header.
- Hardened the no-JS continue endpoint (`POST {prefix}continue`): requires a 2-second minimum token age in regular modes, and is disabled while Under Attack is active for the target path (the interstitial omits the no-JS button and shows a `<noscript>` note, direct `continue` requests return 403, and a `nojs` clearance cookie no longer bypasses active Under Attack; only a PoW clearance passes) (#99).

### Monitoring

- Website tracking limits, top lists and the monitoring size budget are now configurable in `schild.yaml` (#98).

### Cluster routes

- New: declarative cluster routes contract, signed sync and dashboard API endpoints, documented in the client-dashboard OpenAPI spec (#97).

### Upgrade

- From `0.1.0-alpha.8`: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change.

## 0.1.0-alpha.8

### Cluster gateways as servers and central server checks

- New: in a cluster, every gateway appears as its own server in the dashboard switcher, indented under "Cluster" with its status dot (MVP-38, D111). Each server has its own overview, load (from the replicated metric rings and vitals) and server-check page (`/server/<node>/...`), from any dashboard in the cluster.
- New: "Cluster" moves to `/cluster` (redirecting from `/server/group`) with a central **Server-Checks** view (`/cluster/checks`) listing open and accepted findings across all cluster gateways, with filters by server, status and severity.
- Every gateway announces the SHA-256 digest of its newest local server-check report over the mesh (`POST /mesh/v0/tell`, kind `host_check`) and serves the gzipped report on `POST /mesh/v0/ask` only when the digest changed. Received peer reports pass the same 512 KiB, schema and forbidden-content checks as local reports.
- Accepting or reopening a server-check finding of any cluster gateway replicates through the signed `settings` sync (`host_accepted`), so it works from any dashboard in the cluster even while the target gateway is unreachable. An unreachable gateway keeps its last known vitals and server-check report with timestamps. Host agents stay on the gateway where they are enrolled; single mode is unchanged.

### Settings per website

- New: the state of a rule repository can be set for a single website (MVP-34). `websites.<website id>.rules.<repository>.state` in `schild.yaml` takes `off`, `detect` or `block` and holds on every host of that website. A website without a value has the value of the gateway, and the other websites are not changed.
- A repository that is `off` for the gateway stays off on every website: its rules are not loaded.
- A name under `websites` that no website has does not stop the start. schild warns at the start, and `schild ingress reload` warns when a changed Caddyfile leaves such a name.
- The value of a website holds also when the state of the gateway is changed in the dashboard: a website set to `block` in `schild.yaml` blocks while the gateway only detects.
- The rule test of the agent API (`testRequest`) answers with the state of the website it names.
- Only `state` can be set for a website in this version, and only in `schild.yaml`. The dashboard names the websites with a value of their own under "Regeln", for each repository, and says when such a value does nothing because the gateway has the repository off. The agent API lists them in `websites` of a rule repository. A website that has the CRS `off` or on `detect` for itself has the status "bitte ansehen" with that reason, and the start page names these websites below the line of the baseline protection. That line and the metric of the baseline protection are those of the gateway.

### Audit log

- New: the gateway keeps an audit log (MVP-36). Every change has an entry that says who made it, when, through which way (dashboard, agent API, command on the server, configuration, schild itself) and what the value was before. Sign-ins, sign-outs and refused calls are in it too. The dashboard shows it under "Einstellungen" → "Protokoll", the agent API as `listAgentAudit`, the server as `schild audit`.
- An entry never holds a password, a token, a key or a code. A value is recorded only for the fields the action lists. Every other changed field is named without its value.
- Changes are kept 365 days, sign-ins and refused calls 90 days. `audit.keep_days` in `schild.yaml` sets 1 to 36500 days or `unlimited`. `audit.stream` writes a copy of every entry as a JSON line to `stdout` or a file.
- The log is a file of its own, `audit.db` in the data directory. It does not count against `retention.max_size_mb`, and its size deletes nothing. The dashboard shows a hint from 1 GiB on, and a hint when entries cannot be written to the file.
- An entry holds IP addresses as long as it is kept. `retention.raw_ip_days` and the erasure by address do not change it. The export by address lists the entries that name the address. A short `audit.keep_days` is the way to end the addresses earlier.
- In a cluster every server holds the entries of all servers.
- A token of the agent API can write 600 entries an hour. After that a write answers 429 `change_budget`.
- "Freigeben" of an incident and the release of an address are now one transaction each. Before, an own IP or an exception of the same click could stay when the release itself failed.
- `schild.db` goes to schema version 3 at the first start, with a backup.

### Caddyfile without a restart

- `schild ingress load FILE` sends a whole Caddyfile to the running gateway, for a program that builds it, such as the panel of a hoster (D106). `-` reads standard input. The gateway checks it as `schild ingress reload` does, loads it without a restart and keeps it in its data directory. It does not write `ingress.caddyfile`: from the first load on the sent Caddyfile is the one in force, also at a start, until `schild ingress reload -file`. A refused Caddyfile changes neither what runs nor what a start reads. Host only, as the reload. `-check` runs the checks and changes nothing. `-json` prints one object with the result, a code for a refusal and the SHA-256 of the Caddyfile that runs; `schild ingress reload` takes both flags too.
- `schild ingress reload` loads a changed Caddyfile without a restart (D106). It checks what a start checks, and a refused Caddyfile leaves the running one in place. Other listen addresses and another certificate storage still need a restart. A change that would take a website, a host or a name under a wildcard host out of an access lock or the maintenance mode is refused. While such a protection is on, every block that serves a name of the website has to stay as it is. So do the settings of its server, the TLS settings for its names and the order of the websites that share a name with it. A website that loses its name keeps neither its browser check nor its crawler rules: the command warns. On Linux the listening sockets stay open over a reload: in the builder's test no request of 143,900 failed over 200 reloads.
- A reload or a load that puts another Caddyfile in force has an entry in the audit log, with the host account that ran the command. The entry holds a digest, no text of the Caddyfile. A change in an imported file has an entry too.
- The reload compares the sockets Caddy opens: a port without TLS has no HTTP/3. So the first `http://` block on the HTTP port, which Caddy already serves its redirects on, loads without a restart, and so does the removal of the last one. HTTP/3 turned on or off for an HTTPS port still needs a restart, and a block that changes from `http://` to `https://` on a port of its own now does as well.

### Cluster of gateways

- Fixed: a change made on a server in the moment that server stored a change from another server could be lost on every server. This applied to settings, the allowlist, exceptions and logins, from the dashboard and from a command on the host. The server now stores the change of the other server only when its own value is still the one it read, and tries again otherwise.
- Fixed: a server that had just written a change took the next change of another server up to a second late. Every server that took the change sent it back once, and the server then waited a second before it asked that server again. In a cluster of three or more servers the same happened to a change that arrived from two servers. A block set on one server and released on another a moment later ended a second late on the first one. A server now waits only when an answer holds records it cannot take yet.
- Fixed: "Freigeben" and the release of an address could miss a block of the same client that another server set at the same moment, when its record arrived a moment after the click. The server now lifts such a block as soon as its record arrives. A block set after the release stays. The audit log names the lift with `system:release`.

## 0.1.0-alpha.7

### Certificates

- Certificates by DNS challenge at Hetzner, wildcards included: the Caddy module `dns.providers.hetzner` is compiled in and does nothing without its line in the Caddyfile (MVP-37). `schild ingress validate` refuses an empty or unreadable API token; `schild run` logs it and goes on serving the certificates it holds. Tested against a stand-in of the Hetzner API and a test CA, not yet against Hetzner.

### Dashboard

- The dashboard of a gateway that runs alone shows no "Einzelner Server" in the top bar any more. The top bar names a cluster only, and "Kein Cluster" when one is switched on in `schild.yaml` and the server belongs to none.

### Cluster of gateways

- **Breaking: blocks in a cluster are not compatible with 0.1.0-alpha.6.** Blocks and their releases have a new format (D109), and there is no migration. Update all servers of a cluster together. Blocks and releases the cluster shared before are not carried over. A single gateway is not affected. `schild.db` goes to schema version 2 at the first start, with a backup.
- A block is now one entry under its incident number, and a release is an entry of its own. Two blocks of one address no longer share one entry, so a release cannot end the wrong block or be lost because another block came. A release always wins, also against a server whose clock is ahead.
- "Freigeben" in the dashboard ends every block of that address in the cluster. Before, a second block that another server set in the same moment stayed. The agent API ends the one block whose incident it names, also on a server that does not run that block itself.
- Fixed: a server whose table of blocks was full dropped a block, and the cluster took that for a release. The block ended on every server.
- Fixed: "Freigeben" on a server that does not run the block itself (mode "Beobachten", an address in its own list) did not end it on the other servers.
- Fixed: a release was lost when the server could not write to `cluster.db` at that moment. It is now noted in `schild.db` with the release and written until it succeeds, also after a restart.
- Fixed: a server that was away while an address was erased could bring the block of that address back.
- After a release or an erasure, the entry of the block, with the address, leaves `cluster.db` on every server. The entry of the release holds no address.
- A server keeps an entry of a kind it does not know yet and reads it after its update. Later versions can add kinds of entries without a break like this one.
- Fixed: when a cluster was set up, two nodes could each write some of the first keys of the browser check, and the cluster ran with a mix of two sets. Now a node waits until it has all keys of the first set, or until the wait is over.
- Fixed: a setting changed on a node while that node stored a change from another node could stay on that node only. The repair then replaced it with the value of the cluster. The change now goes to the cluster.
- Fixed: "Freigeben" on a gateway could answer 404 when it came in the moment a block of another gateway started there. The incident is now stored before the block starts.
- Fixed: after more than 2,000 incidents of other nodes, a node stopped handing over its own.
- Fixed: the setup code of a first start stayed valid on a node after it took the logins of the cluster.
- Fixed: counts were added twice when a handover at the start broke off and was tried again. A handover that failed at the start is now tried again every 30 s, so the hint `cluster_counts_not_taken` ends without a restart.
- Fixed: a value that a node gave up for the one of the cluster was often not kept in `cluster.db` (table `replaced`), contrary to the documentation.
- The privacy page said "IP-Adressen verlassen den Server nicht" in a cluster too. It now says that they go to the other servers of the cluster.

### Monitoring

- In a container, a volume on the disk of the container's root is no longer counted as a second disk. The hints about a full disk came twice, once for `/` and once for the volume (for example `/data/caddy`). The disk is now shown once, as `/`, with its disk I/O. A volume on a disk of its own stays, and a list in `monitoring.mounts` is shown as written.

### Upgrade

- From 0.1.0-alpha.6: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` needs no change. `schild.db` goes to schema version 2 at the first start; schild keeps a copy of the file from before next to it.
- A single gateway keeps its running blocks and needs nothing else.
- A cluster: update all servers together, not one after the other over days. Blocks and releases the cluster shared under 0.1.0-alpha.6 are not carried over, and a server that still runs 0.1.0-alpha.6 takes no block and no release from an updated one. There is no way back to 0.1.0-alpha.6 with the same `schild.db`: the older version does not start with the newer database.
- The new form of blocks in a cluster is covered by tests and reviews. It has not been measured on several real servers yet.

## 0.1.0-alpha.6

### Security

- An operator's Caddyfile may no longer use `acme_server`: schild refuses it at start and in `schild ingress validate`, wherever it stands. A gateway obtains certificates and issues none, and Caddy's ACME server is the only path to a library with known flaws and no fixed release (go-jose v3: GHSA-mgcc-cww5-fp2q, GHSA-4w3g-jfj2-cw2q, GHSA-vvm8-gf78-28g4). `tls internal` stays available.

### Cluster of gateways

Two to sixteen gateways of one operator can form a cluster (in the code and the contract: a group) that shares its state from node to node, with no database, cache or queue beside it (D105, MVP-27). It is off by default and set up from `schild.yaml` alone: `cluster.enabled`, `cluster.listen`, `cluster.secret_file` and `cluster.peers`, the same on every node. How to run it is described in German under [docs/gateway/03-cluster.md](docs/gateway/03-cluster.md), the wire in [contracts/cluster.md](contracts/cluster.md).

Measured by agents that did not build it: three gateways on one machine ([report](tests/results/MVP-27-group-measurement.md), last run 92 of 92 judged checks), faults, crashes, load, sixteen gateways, clocks and an upgrade in turn on one machine ([report](tests/results/MVP-27-hardening.md)), and sixteen gateways on Linux VMs behind HAProxy with an ACME test server ([first](tests/results/MVP-27-lab.md), [second](tests/results/MVP-27-lab-run2.md), [third](tests/results/MVP-27-lab-run3.md) and a partial [fourth run](tests/results/MVP-27-lab-run4.md)). A fourth hardening run on the tree of this release measured the changed start, readiness, clock rule, removal, hello and drain: no kill clause hit, every new check passes, the failures left are the known limits below. Not measured: real servers with real visitors.

**What is shared**

- Address blocks: a block set on one node, by a scenario, by hand or by an agent, acts on every node within about a second, and a release ends it on every node, also when it is clicked on a node before the block's record came there. A flood of blocks leaves a node in rounds of 200 a second.
- Everything set at runtime in the dashboard or by an agent: switches of the sources, thresholds, CRS levels, rate limits, crawler control, access lock, browser check, rule exceptions and disabled rules, the allowlist and released senders. Every key of the gateway's store travels, whatever feature wrote it, so a setting of a future feature holds on every node without knowing the cluster. Lists and settings are shared entry by entry: two nodes that change different entries both keep their change, also across a cut; for the same entry the later change wins.
- Users, sessions and agent tokens, so one login serves every node, and a visitor who passed the browser check or the access lock on one node passes on the next. A TLS session resumes on every node.
- Certificates, with a Caddyfile: one certificate per name while the nodes reach each other, and the HTTP challenge works whichever node the balancer picks. A certificate always travels with the key that fits it. Certificates a gateway had before it entered a cluster go with it.
- Counts: rate limits, scenarios and the detectors of distributed attacks count for the cluster. Every node tells the others once a second what it counted, so a client that spreads its requests over the nodes gets a limit once. A wave is one wave on every node, its response acts on every node, and ending it in one dashboard ends it on all.
- Events, incidents and single requests: every node keeps those of every node, always. Each dashboard shows the cluster in its lists, searches, request charts and the live view, also what a node recorded that is gone. A node that was away catches up on everything the others still keep, single requests included, also when one of them restarted meanwhile. Each node therefore stores what the whole cluster records.
- One set of CrowdSec Hub rules: the node that downloaded a new index hands it to the others, which take it through the same checks as a download of their own, so new rules settle to block on every node together. A reset of the hub rules on one node holds for the cluster.
- An address erased on one node (Art. 17) is erased on every node, also on one that returns later, and is never handed on.
- The gateways tell each other a keyed hash of what is in force (blocks, settings, access, logins), each with the point of the state it was computed at, and compare hashes only at the same point. So a change on its way is never a difference, also not under a steady stream of changes (many blocks during an attack). The cluster page shows per gateway whether its state is the same, the dashboard names a difference that lasts 30 s, and the node repairs it by itself.
- Two nodes that change the same entry at the same moment end with the same value, the one of the record that won, at once: a node puts in the record that is the state of an entry, not the one it noted first.
- The first keys of the browser check of a new cluster are handed over by one node, the one that keeps the cluster's tasks; the others take them.
- Not shared: `schild.yaml`, `rules.d` and the Caddyfile stay files of the deployment (a hint names nodes whose `schild.yaml` or `rules.d` differ). Per node stay the server check and its accepted findings, the log of agent calls and "last used" of a token, the bound on failed dashboard logins, the values of this moment on the load page, the live view per second and the counters under "Schutzstatus".

**Setting up and names**

- By configuration only: the same `cluster.secret_file` (`schild cluster secret` prints one) and `cluster.peers` on every node; a node lets itself in at its start. A gateway that joins adds what it holds; where both hold the same entry the cluster's value stands and the node keeps its own aside.
- A node is named by `node_name`; with `cluster.name_from_host` by its host name, so one `schild.yaml` can lie on every node; `cluster.name` sets a fixed one.
- The secret file may be read by the group of the service (0640 or 0440), never by others. `cluster.listen` takes a private address, also one of 100.64.0.0/10 (Tailscale, NetBird), or every address (`0.0.0.0`, `[::]`) with a private `cluster.advertise`.
- `schild cluster status` shows the members, `schild cluster remove` ends the membership of one and says so when it did not.
- With `cluster.enabled`, schild does not start when its cluster cannot be set up (secret file missing, too short or readable by others, mesh port in use, a broken node key); `cluster.enabled` needs `cluster.secret_file`. It never runs alone by mistake behind a balancer.
- With `cluster.enabled`, a `proxy_protocol` wrapper in the Caddyfile needs an allow list: otherwise anyone who reaches a node could name any address as theirs.
- In front of the gateways stands a load balancer that passes TCP on: HAProxy in TCP mode or a cloud load balancer without TLS termination. TLS ends on the gateways, and they refuse blocked clients themselves.
- The guide has HAProxy examples and says what a site with TLS on the gateways needs on ports 80 and 443.

**Readiness, stopping and failures**

- `/.schild/readyz` on the web ports answers 503 until a node took the state of the cluster and applied it, took the running counts of limits, scenarios and detectors from a member, and while it stops. A node counts as in step only by a member that is in step itself, so two fresh nodes do not make each other ready with nothing; a cluster that is new as a whole is ready once every node of `cluster.peers` started. A node that never was in step stays out of traffic; a node that was in step once and reaches nobody serves after ten seconds with what it has. A node away longer than 30 days takes the cluster's state like a new one and hands on nothing it held alone, so nothing deleted comes back. A node that is not ready listens and answers 503, and its log says why.
- `systemctl stop` and `schild cluster drain` leave traffic first (the systemd unit and the compose files wait 90 s for it) (`cluster.drain.delay_s`, default 15 s) and give running requests `cluster.drain.grace_s` (default 30 s) to finish. During the delay every answer asks the client to close its connection, so a connection kept open through a balancer loses no request at the stop.
- No request waits for another node. A node that hangs is known as unreachable after about 3 s (HTTP/2 pings), a node that is gone at once.

**Clocks**

- The later change wins in a cluster, so clocks have to agree. The dashboard shows how far the clock of every gateway is off, `schild cluster status` names a member from 5 s on, the dashboard from 10 s on, and a node says in its log when it puts a record off because of a clock.
- A node whose clock is a minute or more off from a majority of gateways that agree on the time leaves traffic by itself until its clock is right. A pair keeps serving, because nobody can know there whose clock is wrong.

**The cluster page and numbers across servers**

- "Einzelner Server" or "Cluster · 3 Server" stands in the top bar of every page. The page "Cluster" shows the totals, a map with the internet above and every gateway below it, and every gateway with whether it takes requests, its requests per second, share of stopped requests and response time of the last minute, CPU, memory and disk, its start, last contact, version, clock, state and configuration; from seven gateways on as a table. A gateway on the map opens its details. A gateway that is not reached shows no numbers.
- Counters and charts show all gateways added up; a filter "Zahlen von" shows one alone, also one that is down. A gateway whose numbers are missing is named with the time they end. Visitors over several gateways are a lower bound ("mindestens"). The dashboard and agent API take `node` on the monitoring and website number operations and answer with `cluster`.
- The dashboard names a gateway that is not reached, a configuration or a state that differs and a clock that is off, with a link to the cluster page. The list of blocked addresses names the node that decided a block, and deleting an address under "Datenschutz" names the servers the deletion reached and the ones still open.

**Tasks that run once per period**

- Tasks such as the rotation of the browser check's keys (and summaries by mail later) follow one set of rules on a single gateway and in a cluster: an interval or a time of day in a named time zone, across the changes of the clock; a run that failed or whose node went away is taken up again and does only the steps not noted as done; a period nobody was up for runs once while it is current. At least once, not exactly once: nodes that cannot reach each other may both run a task.

**Replacing the cluster secret**

- Deploy a new `cluster.secret_file` and restart the nodes one after the other. A node moves to the new cluster by itself and takes along what it held: blocks and lifts, settings, own addresses, logins, erasures, certificates and the state of the tasks. Nothing is deleted by hand. While the change runs there are two clusters side by side that exchange nothing.

**Cost**

- A cluster that has nothing to say asks nothing: the nodes ask each other for events, incidents and requests when one of them said it has some. Requests travel in a compact form, about 60 bytes instead of about 600 each; nodes of the build before and of this one exchange everything in the form the older one speaks. Sixteen idle gateways in one process on one machine: 0.6 CPU seconds per node and minute, 1.67 before these changes.

**Limits** (the guide lists all of them)

- A gateway killed hard lacks the requests of its last second; a gateway so loaded that its writer falls behind drops requests it served itself. The other nodes hold them in both cases.
- A node whose clock is more than a minute ahead is taken late or not at all by the others; in a pair it stays in traffic.
- Limits and waves act with up to a second of delay across nodes; numbers of other nodes show 10 to 20 s late.
- At most 16 gateways.

**Also for a single gateway**

- A single gateway now rotates the keys of the browser check while it runs, not only at its start.
- The baselines the detectors of distributed attacks and the crawl scenario learn live in memory and do not survive a restart. In a cluster a node that starts takes them from a member; a single gateway learns again.

### Blocks

- A block set by hand in the dashboard or by an agent for less than 7 days ended within a minute, at the engine's next sweep. It now runs until its end.

### Upgrade

- From 0.1.0-alpha.5: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` and `schild.db` need no change.
- A single gateway runs as before. The cluster is off unless `cluster.enabled` is set. The dashboard shows "Einzelner Server" in the top bar. A Caddyfile that uses `acme_server` is refused at start; remove that directive first.
- The Debian package brings a unit with `TimeoutStopSec=90s`. With a unit you installed by hand or with Compose, set the same (`stop_grace_period: 90s`) before you run a cluster, so a stop does not cut the drain short. A single gateway stops at once either way.

## 0.1.0-alpha.5

### Rules

- Strictness (paranoia level) and blocking threshold of the OWASP CRS are set in the dashboard (D101): "Strenge und Schwelle anpassen" on the page of the CRS. A change holds at once, without a restart, and wins over `schild.yaml`; "Werte aus schild.yaml einsetzen" gives both back to the file. A threshold above 5 points is named on the page, because a request with a single critical hit then passes.

### Agent API

- The agent API is on by default (D103). Without a token it answers every call with 401, and tokens are still created on the server only (`schild token add`). After the update an existing gateway listens on `127.0.0.1:8789`; `agent_api: {enabled: false}` in `schild.yaml` keeps it off, and the dashboard cannot switch it on against that. If the port is taken, only this listener does not start, requests are not affected.
- The dashboard has a card "Agent-API" under Einstellungen: a switch that opens and closes the listener without a restart, the address, and the tokens with scope, expiry and last use. A value set there holds until "Wert aus schild.yaml einsetzen".
- `schild token add` needs no flags: without them the token reads only and holds 90 days. `--expires` takes 1d to 365d as before.
- Docker: the agent API can be reached from the host. `agent_api.listen` also takes `0.0.0.0:8789`, and the quickstart files publish the port on `127.0.0.1` of the host. Outside a container schild does not open a listener on every interface. An existing installation adds `agent_api: {listen: "0.0.0.0:8789"}` to `schild.yaml` and `"127.0.0.1:8789:8789"` to the ports in `compose.yaml`.
- The docs describe the setup step by step under "Agent-API einrichten", and the features page says what an agent does with it.

### Server check

- `schild check install` sets the server check up with one command (D100): as root on the host it writes the systemd units from the binary, enables the daily run and "Jetzt prüfen" and runs the first check. For a gateway in Docker: `docker cp <container>:/usr/local/bin/schild /tmp/schild && sudo /tmp/schild check install`. `schild check uninstall` removes the units. The docs describe it under "Server-Check einrichten".
- "Jetzt prüfen" no longer gets stuck when `schild.yaml` does not load: the check removes the request before it reads the config.
- A server without any firewall rule and without iptables is reported as "Keine Firewall auf dem Server aktiv" instead of "nicht lesbar".
- The dashboard names the install command where the server check is not set up yet, and the overview shows the Server card only once a report exists.
- Findings can be marked as accepted in the dashboard, with a note (D102): for example an open port that a firewall in front of the server closes. An accepted finding no longer counts as open, stays listed and can be opened again; it is open by itself when the check reports it with a higher severity.
- `schild init` and the quickstart files turn the Server section on (`host_check: {}`); the compose templates carry the mounts of the server check as comments.
- A report written in the same second as the one before is no longer skipped by the gateway.
- Findings about open ports say what the check can know: a service listens on a public interface and "könnte von außen erreichbar sein". Whether a firewall on the server or at the hoster closes the port, the check cannot see from inside; the text says so and points to accepting the finding. "Keine Firewall auf dem Server aktiv" names the firewall of the hoster the same way.
- The results of the server check are one list in the dashboard: one line per check with level, title, area and the main fact, the detail opens on click. The list can be searched (title, explanation, port, package, path) and filtered by state (open, not readable, accepted, in order) and area. The installed software has its own section.

### Upgrade

- From 0.1.0-alpha.4: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` and `schild.db` need no change.
- After the update the agent API listens on `127.0.0.1:8789` and answers 401 without a token. `agent_api: {enabled: false}` in `schild.yaml` keeps it off.
- The server check is new to set up: `sudo schild check install` on the host. With Docker, copy the binary out of the container first and add the two mounts and the variable the command prints; the docs describe it under "Server-Check einrichten". With the check set up by hand before, run the command once as well: it replaces the units.

## 0.1.0-alpha.4

### Release

- `checksums.txt` is signed with cosign (keyless). The release carries the signature as `checksums.txt.sigstore.json`; it covers every archive and package the file lists. The command to check it stands in the release notes and in `SECURITY.md`.
- The build provenance is attached to the release as a file, `provenance.sigstore.json`, for checks without access to the GitHub API. `gh attestation verify` works as before.
- From this release on the release tag is signed by the maintainer who sets it. The tags of 0.1.0-alpha.1 to 0.1.0-alpha.3 are annotated and not signed.
- The base images of the build are pinned by digest, and the build gets pnpm through corepack.

### Docs

- The installation docs describe the package for Debian and Ubuntu: installing with the installer script or by hand, both cases (schild as your Caddy, schild behind your web server), updating through apt, removing. README and start page name the package as one of the ways to install.

### Upgrade

- From 0.1.0-alpha.3: change the image tag, run `sudo apt update && sudo apt install schild` and `sudo systemctl restart schild`, or replace the binary and restart. `schild.yaml` and `schild.db` need no change. The gateway itself is the one of 0.1.0-alpha.2.

## 0.1.0-alpha.3

### Packages

- Debian and Ubuntu packages (MVP-31): every release carries `schild_<version>_linux_amd64.deb` and `schild_<version>_linux_arm64.deb`, listed in `checksums.txt` and covered by the build provenance. One package serves Debian 12 and 13 and Ubuntu 22.04 and 24.04. It installs `/usr/bin/schild`, both systemd units and the geo data, creates the user `schild`, and starts nothing. An upgrade replaces the files and never restarts the service; it names `sudo systemctl restart schild`. `apt purge` deletes `/etc/schild` and `/var/lib/schild`.
- From this release on the release workflow publishes a signed apt repository with the channels `alpha` and `stable` and an installer script under `https://pkg.deutschland-schild.de`. The installation docs name it once it is checked against this release.

### Upgrade

- From 0.1.0-alpha.2: change the image tag (or replace the binary) and restart. `schild.yaml` and `schild.db` need no change. The gateway itself is the one of 0.1.0-alpha.2; this release adds the packages.
- A server installed from the tarball stays as it is. The package puts the binary to `/usr/bin/schild` and the units to `/usr/lib/systemd/system`; moving an existing tarball installation to the package is not described yet.

## 0.1.0-alpha.2

### Gateway

- A second `Content-Type` header no longer gets a JSON body past the depth and syntax check: the body is checked for every value that picks a parser, not only for the first. Values the rules read as JSON but Go does not (`application/json x`, `application/a+json-seq`) are checked as JSON too.
- Bodies of an `application/…+xml` type (`application/atom+xml`, `application/vnd.x+xml`) go through the XML parser like `application/xml`.
- A `;`, a bad escape or a parameter sent twice no longer hides a login from the scenarios and limits: `/wp-login.php?action=lostpassword&action=login` counts as a login attempt, a preset limit on `task=reset.request` holds with other parameters around it, and of a user name field sent twice the last one counts, as in PHP.
- On `/wp-login.php` the action is read as WordPress reads it: from the body over the query, and a value WordPress does not know is a login. `?action=register` with `action=login` in the body, or `?action=anything`, no longer keeps login attempts out of `login_bruteforce`, `credential_stuffing` and `account_wave`. Lost password, registration and the other actions stay no login attempts in the form WordPress sends them; a body schild cannot read as a form (multipart) counts as a login attempt.
- A trusted proxy is never blocked or limited itself. When its forwarding header names no client, the request is attributed to the proxy, and a block there would have hit every visitor behind it. Trusted is loopback only unless `ingress.trusted_proxies` names more: a proxy or load balancer on another host or in a Docker network belongs there.
- `route_wave` and `inconsistency` need at least 3 senders in the window: one client alone can no longer tighten a login route for everyone.
- A client that names a search engine in its User-Agent but comes from outside that bot's published ranges is treated by `aggressive_crawl` like any other client. Without fresh ranges for the bot nothing changes: counted, not acted on.
- Requests with a `Host` no website has no longer push the crawl baselines and learned session cookies of real websites out of the tables.
- `schild firewall run` builds its table again only when the table is gone. Before, any error while writing the blocks rebuilt it, which emptied a table that was intact.
- The firewall gets no block that shares an address with Eigene IPs, a trusted proxy or the server itself, also when only one address of a blocked IPv6 /64 is yours: the firewall drops before schild could let it through.
- IPv6 blocks go into the firewall sorted and without overlaps. /64 blocks side by side become one interval, and `schild firewall status` and "Sperren" still list and count each of them.
- Bot range lists are refused when they redirect to another host, name a private, loopback or link-local range, or a range wider than /16 (IPv4) or /32 (IPv6). The ranges fetched before stay in use.
- The agent API names the client address (D99): `ip` on events, incidents and requests for as long as the gateway keeps the address (`retention.raw_ip_days`), next to pseudonym and /24, and an `ip` filter on `listAgentEvents` and `queryRequests`. A block is still named by event, incident or pseudonym, never by address. The API document is shorter and matches the code: the `filter` parameter, the error codes `busy`, `no_snapshot` and `filter_unavailable`, "profile" instead of "mode" in `getAgentStatus`.
- At a full connection limit the search for an idle connection to close looks at 64 connections instead of 16.
- The live numbers of one website (`/monitoring/now?site=…` and the website list) are over 60 seconds from the website's first request on. In its first minute after a start they named a window of 10 to 50 seconds, which the API document does not allow, and rates up to six times too high.
- A start that `schild run` refuses (a Caddyfile it does not accept, a port in use) ends like a run: background work stopped, events written, stores closed. Before, it returned while that work was still writing into the data directory.

### Upgrade

- From 0.1.0-alpha.1: change the image tag (or replace the binary) and restart. `schild.yaml` and `schild.db` need no change.
- With `schild firewall run`: update it together with the gateway, both come from the same image.
- An agent that reads the agent API now gets client addresses. With a cloud model, everything the agent reads leaves the server; `retention.raw_ip_days` sets how long the gateway keeps an address.
- On a WordPress site more requests count as login attempts than before: a POST to `/wp-login.php` with a body schild cannot read as a form, or with an action WordPress does not know.

## 0.1.0-alpha.1

First public alpha of the Schild Gateway.

### Gateway

- The first gateway version has no labs features (D72): no signals or feedback, no network rules, bundles, withdrawals or relay stream, no review queue of network recommendations. The config keys `network`, `channel`, `labs`, `min_independent_operators`, `test_profile`, `relays`, `remote_rules`, `signals`, `site_key` and `behaviour.distributed.wave_hint` are refused as unknown keys; delete them (also `network: {enabled: false}`) from `schild.yaml`. The dashboard pages Verbund, Freigaben and Signale are gone. `schild-lab` and `schild-relay` stay planned parts.
- The default way in is the Caddy swap (D79): `schild init -caddyfile FILE [-caddy-storage DIR]` writes a starter `schild.yaml` with which schild runs as your Caddy: schild is a Caddy distribution with the WAF module built in. It loads the same Caddyfile and starts with a copy of Caddy's certificates in `/var/lib/schild/caddy`, so nothing is issued again and Caddy's own storage is never changed. init lists the sites, the lines the Caddyfile still needs (the snippet `(schild)` and `import schild` per site with a backend), the copy commands, the swap and the way back. It never edits the Caddyfile. `-caddyfile` and `-upstream` exclude each other.
- `schild ingress validate` prints the lines to add when a site lacks `schild` and then checks, as the current user, what would break after a swap (D79). It refuses (`result: REFUSE`, exit 1) a data directory this user cannot write, where the lock and the databases go; a certificate storage that exists but that this user cannot read or write, also behind a symbolic link, with the `chown` command (in a container one numeric `chown` for the whole data volume) and the consequence in plain words (cannot read: no start or failing sites; cannot write: no renewal); a log file of the Caddyfile this user cannot write; and, under systemd, a log file outside the `ReadWritePaths` of `schild.service`, with the drop-in to add. When systemd runs but the unit cannot be read or is not installed, such a log file is a warning that says which of the two, and the result is `PASS with warnings`. The full check ends with one result line and keeps Caddy's provisioning log lines off the terminal. The full check also runs in a container with a read-only root file system (its temporary directory falls back to the data directory). `-adapt-only` reads the Caddyfile only: no data directory, no certificate storage, no provisioning, no file access. The whole report is on stdout; a refusal is no longer repeated on stderr.
- `schild init [-config FILE] [-upstream URL] [-node-name NAME] [-force]` writes a starter `schild.yaml` for schild behind a web server (D78). It never overwrites an existing file without `-force` and does not write through a symlink.
- `schild dashboard setup-code` prints the one-time code for the first login again while no password is set (D78). The start log keeps the field `setup_code` and adds `dashboard_url`.
- The store migrates itself (D75): `schild run` brings `schild.db` to the schema of the binary in one transaction and writes the copy `schild.db.backup-v<N>` first. A database of a newer schild or of a build before this release is refused with a message that names the file; nothing is written. Other commands never migrate and ask for a restart.
- The dashboard checks the `Host` header against DNS rebinding (D76). It answers under `localhost`, any IP address, the host of `listen.dashboard` and the names in the new config key `dashboard.allowed_hosts`; any other name gets 403 with the line to add.
- The session cookie works over plain HTTP in a tunnel or VPN (D76): `Secure` whenever the request came over HTTPS, not on loopback, and not when the browser itself states it loaded the dashboard over plain HTTP.
- Test-lab switches do nothing in release builds (D77): `SCHILD_HOST_AGENTS`, `SCHILD_WAF_MAX_EVALS`, `SCHILD_WAF_QUEUE_WAIT_MS`, `SCHILD_EVENTS_NDJSON_DIR`, `SCHILD_CROWDSEC_HUB_URL` and `SCHILD_ALLOW_TEST_KEYS` are ignored.
- Operator rules cannot switch the rule engine or the request body off (D80). `SecRuleEngine`, `SecRequestBodyAccess`, `SecRequestBodyLimit`, `SecRequestBodyNoFilesLimit`, `SecRequestBodyInMemoryLimit`, `SecRequestBodyLimitAction` the actions `ctl:ruleEngine`, `ctl:requestBodyAccess`, `ctl:requestBodyLimit` and `Include` in `rules.d` are refused at start and at a sync, with the reason. Before, such a rule made schild pass an empty request body to the backend. To leave a path out of the CRS use `ctl:ruleRemoveByTag=OWASP_CRS`.
- The server check judges the firewall for IPv6 too (D81). When the host has a public IPv6 address and only IPv4 is filtered, `firewall.active` and `firewall.default_incoming` are findings instead of ok. With iptables the check also reads `ip6tables-save`.
- The event list of all websites names the website of every row.
- An address without a known country (127.0.0.1, private ranges) shows a globe icon instead of the letters ZZ as a broken flag.
- Less is redacted (D85). The User-Agent is stored as sent: an app name with a build number no longer reads `[redacted]`. In paths, query values and rule messages only values that look random count as tokens (32 characters or more, digits and letters mixed), so long slugs and file names stay readable. Parameter names like `zipcode`, `country_code` or `monkey` no longer count as secret. Passwords, tokens, JWTs and e-mail addresses are redacted as before.
- The page "Server" no longer shows the container image ("Distroless") as the operating system. In a container without a host report it shows the kernel's name (Linux); with a host report it shows the server's distribution as before.
- Rule exceptions are set and removed in the dashboard (D84), no longer only through the agent API: "Ausnahme anlegen" under "Eigene Regeln und Ausnahmen", in the detail of an event next to the rule that hit, and on a possible false positive, where the form opens filled. The page "Eigene Regeln" is now "Eigene Regeln und Ausnahmen", with two tabs, "Eigene Regeln" first and "Ausnahmen" behind the second, which also lists the possible false positives of all websites; the overview of the rules counts the exceptions. The page "Ausnahmen" of a website is gone, its address leads to that tab. Exceptions for the same field are one entry in the list, however many parts an agent had to set: the rules together, grouped by what they look for, removed with one click.
- Single rules come out of a rule exception (D86): an × next to each rule number in the dashboard, `rules` in the body of `removeAgentException` for agents. The exception stays for the other rules with its reason and author; the last rule out removes it.
- The dashboard says that the mode is about single requests and that only the scenarios block an address for a while: a line under "Modus" with how many scenarios block and a link to them, a note on "Szenarien" while none blocks. "Automatisch sperren" and "Freigeben" say that the rules block requests, not addresses.
- The sidebar of a website or a server lists only its own pages. Schutz (Regeln, Verhalten & Limits, Eigene IPs) and Einstellungen hold for all websites and stand under "Alle Websites"; their pages no longer keep the last website in the switcher.
- The password page of an access lock has no line above the password field; the line stays where a page holds its own text above a second part "Mit Passwort weiter".
- A maintenance switch on the page "Zugriffsschutz" of a website: everyone gets the maintenance page "Wir sind gleich wieder da." with 503, only Eigene IPs get through, with an optional text. It is a whole-website access lock with Eigene IPs as the way in; while another protection is set, the switch stays off and says so.
- The website cards on "Alle Websites" show the last 24 hours (requests, share stopped, response time) instead of the last minute, which is empty most of the time on a small website. "p95" is gone from the visible copy: "Antwortzeit" with "95 von 100 Anfragen waren schneller", and the latency chart names its lines that way.
- Every blocked address in one list (D87): the new page "Sperren" shows each address schild blocks now, with reason, duration, incident and a button to lift it, and the stopped requests of all websites with the search for an incident number. "Szenarien und Limits" moved below "Regeln"; "Verhalten & Limits" and the page "Vorfälle" are gone, their old addresses lead to the new pages.
- Blocks go into the server's firewall when you want (D87): `schild firewall run`, the same image as its own small container with `NET_ADMIN` (or a systemd service), asks the agent API for the running blocks (new scope `firewall:sync`, a long poll) and keeps its own nftables table `inet schild`, which drops the traffic of blocked addresses to the ports 80 and 443 until each block ends. A block or a lift reaches the firewall within a second; "Sperren" shows per address whether the firewall holds it. `schild firewall status` and `off`; a Compose service and a Kamal example are in the docs.
- Unblocking an incident in the dashboard ends its timed block, not only for this client's requests: the address leaves the list of blocks and, within a second, the firewall. "Freigeben" on "Sperren" opens the same unblock (false positive or not, the address as an own IP if wanted).
- Addresses are blocked by hand in the dashboard (D88): "Adresse sperren" on "Sperren", on an event and on an incident, for 1 hour, 24 hours or 7 days with a reason. The block reaches the firewall within a second like any other. Own IPs, the server and private addresses are refused; mobile, CGNAT and Tor addresses need a confirmation.
- One click blocks the address of an event, an incident or a row of "Ereignisse" and "Zugriffe": data-centre addresses for 7 days, every other address for 24 hours, with the event as reason and "Rückgängig" in the notice. Another duration and "Zu Eigene IPs hinzufügen" sit in the "…" menu beside it; rows of addresses already blocked or on Eigene IPs offer no block.
- A request a rule stopped no longer reads "Gesperrt": its incident is "Anfrage gestoppt", "Durchlassen" lets the person pass those rules for 24 hours, and the address can still be blocked. A blocked address has "Sperre aufheben"; the dialog says that it ends on every website of the server and that the rules let the address pass for 24 hours. Adding the address to Eigene IPs is off by default there.
- The page "Schutzstatus" is part of "Einstellungen › Allgemein": the 24-hour numbers, what blocks, the top patterns and the version. A box at the top appears only when the Grundschutz is degraded or off.
- The login page names the right command for a forgotten password (`schild dashboard reset-password`), the setup page `schild dashboard setup-code`.
- No protection mode any more (D89): each rule source (OWASP CRS, CrowdSec Hub, own rules), each scenario and each limit has its own switch, and nothing sits above them. The dashboard drops the mode from the header, the overview, the settings and the setup; "Einstellungen" shows where each source stands. Rule updates from the CrowdSec Hub are no longer approved one by one: they only detect for the settling time and then block on their own while the hub is set to block. Only the test profile blocks nothing. A `mode` line in an older `schild.yaml` is ignored with a warning; `mode: observe` sets the rule sources it leaves open to "erkennen". New installations start with the CRS blocking; set `rules.crs.state: detect` for a careful start.
- A rule source on "Erkennen" shows its matches as "Erkannt" in the dashboard, with the reason "Regelquelle steht auf Erkennen" (D90). Before they read "Notiert", and the filter "Erkannt" showed nothing for them. A CrowdSec update that still settles says "Update wartet noch".
- The dashboard says when a proxy in front is not trusted (D91): "Schild sieht nur die Adresse deines Proxys". Behind nginx on the Docker host every visitor counted as the Docker bridge address and no scenario could block anyone. The Docker quickstart now publishes port 8080 on 127.0.0.1 only and trusts the Docker networks; the docs explain `ingress.trusted_proxies` for Docker, load balancers and Cloudflare and show the nginx and Apache lines.
- `schild init -upstream` writes `listen.proxy: "127.0.0.1:8080"`: only the web server on the same machine reaches schild. Before, port 8080 listened on every interface.
- The quickstarts and the release README no longer say that schild starts in observe mode and blocks nothing: the OWASP CRS and your own rules block from the start.
- Scenario defaults (D92): four of the five scenarios (`login_bruteforce`, `credential_stuffing`, `path_probing`, `waf_repeat`) default to `block` and act after the 14-day learning period; `aggressive_crawl` defaults to `observe`. The dashboard marks the recommendation on each switch and can apply it in one click.
- Browser check and Under Attack per website (MVP-12): "Kurze Prüfung", a short proof-of-work page served by the gateway itself, with a button for browsers without JavaScript, no third party and no tracking. Off by default; "Bei Auffälligkeiten", "Immer" or, for at most 24 hours, Under Attack for the admin and login pages or the whole website. Only page views are checked: APIs, POSTs, assets, verified good bots and your own addresses always pass. Dashboard: the website's "Zugriffsschutz".
- Scenario thresholds are set in the dashboard (D93): "Schwelle anpassen" at every scenario, with the built-in value next to it. They were configurable in `schild.yaml` only.
- "Szenarien und Limits" shows one status on the page "Regeln" (D94), and says "Würde sperren" during the learning period instead of counting scenarios as blocking.
- Preset rate limits are switched one by one (D95, `behaviour.preset_limit_modes`). Left open, the limits for login, password reset and `xmlrpc.php` limit from the first day; search, contact forms and API writes only count. A route several systems share (`/login`, `/api/**`) is listed once under a neutral name.
- The maintenance mode works together with an access protection (D98). It is a switch of its own: it closes the whole website for everyone outside your own IPs, also when single paths are protected by a password, and that protection stays as it is. Before, the protection had to be removed first. A protection that was the old maintenance switch becomes the maintenance mode at the next start.
- The event list shows a blocked address as what it is: "IP gesperrt" with the address, where it comes from, the incident and the result "Gesperrt". The same for a scenario hit and an exceeded limit. Before, such a row read "Hinweis, Ereignis" with every other column empty. Every event type has its German name.
- "Alle Websites" shows the stored 24-hour numbers of every website right after a restart. Before, a card stayed empty until the website's first request since the start, and a quiet website read "unbekannt"; it now reads as quiet once the gateway has run for five minutes.
- The detectors of distributed attacks ("Wellen") are set under "Regeln › Szenarien und Limits › Wellen" (D97), each with its switch and "Schwelle anpassen". The waves they found are listed in the same tab. Both stood under "Sperren", and the thresholds were configurable in `schild.yaml` only.
- The list of limits shows what is requested on this server (D96): every limit counts the requests that fall under it, and preset limits on their recommendation without a request in 24 hours are folded away until asked for.
- The dashboard shows the running version at the foot of the sidebar, a test build marked short.
- The dashboard lists the rule exceptions in force (D83): under "Eigene Regeln", on the repository they belong to and under "Ausnahmen" of the website, with field, reason and the rules left out. Until now only the agent API showed them.
- The detail of a CRS rule shows the rule as written, with its chained rules and the CRS file it comes from (D82), in the dashboard and the agent API. The dashboard shows the rule text of every repository open, with copy and download.
- Dashboard: a behaviour hit of a scenario that only counted says why nothing was blocked (the scenario has its own switch, independent of the gateway mode) and can set the scenario to block from there. Detail panels are wider on large screens and step to the previous and next entry with buttons or the keys K and J.
- Dashboard settings that no longer fit a changed `schild.yaml` are reported (baseline reason `dashboard_settings_dropped`, `schild status`, `schild preflight`) instead of being dropped silently (D78).

### Packaging and release

- Container image `ghcr.io/deutschland-schild/schild:<version>` for linux/amd64 and linux/arm64, published by the release workflow on a tag `v<version>`. There is no `latest` tag for pre-releases. The image is signed with cosign (keyless) and carries an SBOM and build provenance.
- Release tarballs `schild_<version>_linux_amd64.tar.gz` and `schild_<version>_linux_arm64.tar.gz` with `checksums.txt` (sha256) and a GitHub build attestation. Each holds the static binary `schild` (the one in the image), the hardened systemd units `schild.service` and `schild-firewall.service`, the geo data, `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES` and `README.txt`.
- Docker quickstart in `gateway/deploy/quickstart` (`compose.yaml`, `schild.yaml`): one locked-down container in front of your application, the dashboard on the host's `127.0.0.1:8788` only.
- Docker quickstart for the Caddy swap in `gateway/deploy/quickstart/caddy` (`compose.yaml`, `schild.yaml`): the same locked-down container on ports 80 and 443 with your Caddyfile; a one-shot service copies Caddy's certificates into schild's volume.
- systemd unit `docs/ops/systemd/schild.service`: runs `schild run -config /etc/schild/schild.yaml` as the user `schild`, writable only below `/var/lib/schild` and, for the log files of a Caddyfile, `/var/log/caddy` when it exists. One unit for both setups; ports 80 and 443 through `CAP_NET_BIND_SERVICE` only.
- Every published artifact is a release build (test keys and the test profile are refused) with the dashboard built in. The image build makes the dashboard itself and stops without it. A plain `docker build -f gateway/Dockerfile .` is a release build too; dev images (`make gateway-image`, `make images`) are labelled `de.deutschland-schild.build=dev` and never published.
- The image build needs only `contract/`, `gateway/` and `dashboard/`, no lab or relay sources.
- The DB-IP Lite geo data in the image is pinned to one month and checked by sha256 in every build.

### Upgrade

- First release, nothing to upgrade from. A `schild.db` of a build before this release is refused at start: move the file away, schild creates a new one and shows a new setup code.
- A dashboard opened under a DNS name (own reverse proxy, VPN name) needs that name in `dashboard.allowed_hosts`.

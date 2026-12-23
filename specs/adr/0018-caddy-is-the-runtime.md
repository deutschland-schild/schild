---
id: ADR-0018
title: Caddy Is the Runtime, Schild Is a Set of Caddy Modules
scope: gateway
status: accepted
date: 2026-12-22
supersedes: ""
summary: Caddy owns the process, the command line, the config and its reloads; Schild checks in Provision, starts in Start and keeps its state in a pool keyed by the data directory.
---

# ADR-0018: Caddy Is the Runtime, Schild Is a Set of Caddy Modules

## Context

Schild ran Caddy in two ways. `schild run` owned the process and drove an embedded Caddy, with a gate bound for the whole process and reload code of its own. The plugin for `xcaddy` was a Caddy module. Every change of the start, the reload or the stop had to be made and tested twice, and the tests of the application covered only the first way.

## Decision

1. **One way in.** The `schild` binary is Caddy's command line (`caddycmd.Main()`) with the app module `schild` compiled in. An `xcaddy` build uses the same module.
2. **`Provision` checks, `Start` starts.** `Provision` reads files and looks at the database. It opens no port, writes nothing and starts nothing, because `validate` runs it next to a running gateway. This holds for Schild only: Caddy itself opens the log files of the Caddyfile and creates its internal CA (`tls internal`) while it validates. `schild ingress validate` uses a temporary storage and opens no log file. `Start` builds the gateway.
3. **State outlives a config.** The running gateway lies in a `caddy.UsagePool`, keyed by the data directory. A reload finds it there, with its counters, its database and its management listeners.
4. **A reload takes effect at Caddy's event `started`.** Every load of a Caddyfile, from a command, a file or the routes of a group, is a full Caddy config. A load that fails before the event has changed nothing.
5. **Requests wait for the start.** Caddy starts its apps in random order. A request that comes before the gateway waits up to 10 seconds and is then answered 503. It never reaches the application uninspected.
6. **The admin API is a Unix socket** with mode `0600` in the data directory. The host commands use it, and on a network address they are refused.

The order of the `schild` directive and the refusal of unprotected backends stay as ADR-0014 says.

## Consequences

- **Positive:** One start, reload and stop for both builds, and the tests of `internal/core` run through it. `run`, `reload`, `validate` and `adapt` behave as with stock Caddy.
- **Trade-offs:** The command line changed (`--config`), the log has Caddy's format, and Caddy's module lifecycle is a dependency. An error that passes through Caddy loses its type, so a command that answers with a code checks before the load as well.
- **Enforcement:** `gateway/caddyplugin/*_test.go` (lifecycle, reload, every way to load a Caddyfile) and `gateway/internal/apptest`, which starts the gateway through Caddy.

## Alternatives Considered

- **Keep both ways:** the double work stays, and errors in the way the tests do not take are found late.
- **Build the gateway in `Provision`:** requests would never wait, but `validate` would migrate the database, delete temporary files and take the port of the group from a running gateway.
- **Start on the first request:** the start then has no fixed moment, and `validate` could trigger it.

## Related

- RFC: [`RFC-0153`](../rfcs/0153-schild-core-caddy-module.md)
- Feature Spec: [`FEAT-01`](../features/ingress-and-proxy.md)
- Related ADRs: [`ADR-0003`](0003-bounded-waf-and-fail-closed.md), [`ADR-0007`](0007-separate-listeners-and-auth-models.md), [`ADR-0014`](0014-embedded-caddy-ingress-runtime.md)

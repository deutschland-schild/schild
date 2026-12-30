---
id: RFC-0182
title: Show which value of a setting applies on which gateway
status: implemented
tier: 3
area: gateway
issue: "#182"
pr: ""
updated: 2026-12-28
summary: A dashboard page that shows every setting with its value, where it comes from and on which gateway of a cluster it differs. The gateways exchange their settings for it, and secrets stay hidden.
---

# RFC-0182: Show which value of a setting applies on which gateway

## 1. Problem & Goal

Where the value of a setting comes from:

1. **If** the Caddyfile has a line for it, that line applies. The dashboard cannot change it.
2. **Else, if** somebody set it in the dashboard, that value applies.
3. **Else** the default applies.

In a cluster:

- The values of the dashboard are **the same** on every gateway.
- The Caddyfile is **not**. Every gateway has its own.

So one click in the dashboard can work on one gateway and not on the other:

```caddyfile
# web-1: no line for crs

# web-2:
{
	schild {
		waf {
			crs {
				mode detect
			}
		}
	}
}
```

An operator sets the OWASP CRS to `block` in the dashboard:

- web-1 blocks.
- web-2 goes on detecting, because its Caddyfile says so.

The dashboard says only that the configuration of web-2 differs. It does not say:

- which setting differs,
- which value applies on web-2,
- at the switch itself, that web-2 ignores it.

**Goal:** For every setting an operator sees which value applies on each gateway, and whether it comes from the Caddyfile, the dashboard or the default.

## In the code

Everything lies in one new module, `schild.settings_introspection`:

```text
gateway/feature/settings_introspection/
  settings_introspection.go   ProvidesSettingsIntrospection, the only public API
  caddymodule/
  internal/                   the list, the filter for secrets, the comparison,
                              the question to the other gateways, the endpoint
```

It is for display only. Nothing in a gateway depends on it, and without it only the page and the hints are missing.

```text
(1) waf, behaviour, storage, agent_api --+
(2) schild { … } ------------------------+
(3) the rest of the Caddyfile -----------+--> settings_introspection --(5)--> dashboard
(4) the other gateways ------------------+
```

**(1) What was changed in the dashboard.** Only the module itself knows it. The new interface is the only new public API:

```go
package settings_introspection

// ProvidesSettingsIntrospection is for display only. Only a module needs it whose settings
// people can change in the dashboard.
type ProvidesSettingsIntrospection interface {
	SettingsIntrospection() SettingsIntrospection
}

type SettingsIntrospection struct {
	Settings []IntrospectedSetting
}

type IntrospectedSetting struct {
	Path    string // as in the Caddyfile: "storage.keep_events"
	Value   string // the value that applies, as in the Caddyfile: "30d"
	Changed bool   // somebody changed it in the dashboard, or over an API
}
```

**(2) What stands in `schild { … }`, and the defaults.** The new module reads both itself, so the other modules need no code for it. It does for display what Caddy does at a start: it makes an empty module, fills it from the JSON and calls `SetDefaults`. The copy is never started.

```text
Caddyfile       --(a) Schild-->   JSON                      --(b) Caddy-->   Go struct
max_size 5GB                      "max_size": 5000000000                    MaxSize = 5000000000
```

- Exists: (a) and (b), and the JSON in `SchildCore.SettingsJSON`.
- New: `caddyfile_settings`, our package for (a), learns the way back from the struct to `max_size`, `5GB`. It moves from `internal/core` to `internal/lib`, so that a module may import it.
- A setting in the JSON comes from the `caddyfile`, every other one is the `default`. For `profile`, `node_name`, `data_dir` and `health` nobody can tell, because the JSON has their defaults already. The page shows these four without a source.

**(3) The websites and the rest of the Caddyfile.** The core hands the config to every module with the interface `modules.RecordsAppliedConfig`. It exists, and `audit_log` uses it. New is only that more than one module can have it. The new module filters the config at once and keeps only what may be shown.

**(4) The other gateways.** web-1 asks web-2 for its settings. `cluster.ProvidesGroupExchanges` exists for such questions. Nothing changes in `cluster`.

**(5) The page** gets its data from `GET /api/v0/settings-introspection`, a new endpoint through the existing `dashboard.ProvidesDashboardEndpoints`.

**Why a new module:** only one place sees the whole Caddyfile and filters the secrets. In `cluster` the same would work, but `cluster` gets only a hash today, and a gateway without it would have no page.

**Costs:**

- Four modules write down the names of their settings, `behaviour` has many. A test finds a missing or a wrong one.
- The copy in (2) has to be filled as the real module is. A test compares the two.
- The settings that are meant to differ, such as `node_name`, are listed twice: in the new module, and in `cluster` for its hash.
- **Deviation:** `SettingsIntrospection` is a struct around one list. Other interfaces of this kind return the list itself.

## 2. Scope & Non-Goals

- **In scope:**
  1. The cluster notices a difference in the websites and the options of Caddy too.
  2. The page with all settings, the differences first. Without a cluster it has one column.
  3. A hint at a control when the change has no effect on another gateway.
- **Explicitly out of scope:**
  - Changing a Caddyfile, or copying it to other gateways.
  - The file and the line of a setting. Caddy does not keep them.
  - Letting the dashboard change a value that stands in the Caddyfile.
  - One dashboard for many clusters.
  - The agent API and the integration API. Neither gets the list.

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/cluster.md`, `specs/features/gateway-dashboard.md`
- **Contracts / Schemas / OpenAPI:** `contracts/cluster.md` section 14 (formats and limits), `contracts/api/client-dashboard.openapi.yaml`

**The page "Was gilt wo":**

```text
Unterschiede (2)
  waf.crs.mode
    web-1   block     Dashboard
    web-2   detect    Caddyfile
  shop.example · basic_auth
    anders, Wert verborgen

Darf verschieden sein (1)
  node_name   web-1 / web-2

Überall gleich (178)
```

**At a control:** "Gilt nicht auf web-2, dort steht `detect` im Caddyfile."

**What is shown.** A Caddyfile can hold a secret anywhere, so a value is hidden unless the code names it as harmless:

| Part | Value |
| --- | --- |
| `schild { … }`, and `schild` in a website | shown, except the headers, the resource attributes and the user name of `export.otlp`; of a URL only the scheme, the host and the port |
| hosts, listen addresses, targets of `reverse_proxy`, `trusted_proxies`, timeouts, sizes, `root`, `encode`, `redir` | shown, of a URL only the scheme, the host and the port |
| `rules.d` and everything else | only "same" or "different" |

**Between the gateways:**

- They are asked only when somebody opens the page, or a page with a hint while the configuration of a gateway differs.
- One that does not answer within 2 s, or runs an earlier release, is shown as "keine Auskunft".
- **This changes an earlier decision:** gateways never sent each other their configuration (D32). Now they do, but only to show it. A gateway never uses a value it got this way ([ADR-0019](../adr/0019-settings-travel-for-display-only.md)).

## 4. Acceptance Criteria

- **AC-1:** Given two gateways whose Caddyfiles differ only in the `schild` block of one website, when they compare, then each names the other as differing.
- **AC-2:** Given two gateways that differ only in the target of a `reverse_proxy`, the page shows both targets.
- **AC-3:** Given `crs { mode detect }` on web-2 only and `block` set in the dashboard, the page shows `block` from the dashboard on web-1 and `detect` from the Caddyfile on web-2, and the control on web-1 names web-2.
- **AC-4 (Secrets):** Given a Caddyfile with a DNS token, a password hash, an `Authorization` header, a password in a URL, a header of the export and a directive of an unknown plugin, none of these values is in an answer to another gateway, an answer of the dashboard API or a log. A difference in one of them is shown as a difference.
- **AC-5:** Settings that are meant to differ, such as `node_name`, cause no hint and stand in a section of their own.
- **AC-6:** Given a gateway of an earlier release, or one that does not answer, the page says "keine Auskunft" for it, compares the others, and never says that it has the same settings.
- **AC-7:** Without a cluster the page shows one column, and no request leaves the gateway.
- **AC-8:** Every setting of the reference `docs/gateway/05-caddyfile.md` is in the list.
- **AC-9:** An answer that is too large or malformed is refused, and the page stays usable. A field it does not know is ignored, because the other gateway can run a later release.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** The list has internal addresses and paths. It goes to members of the cluster and to people signed in to the dashboard. Both exist today with the same trust. The allowlist of the config has IP addresses of people; they are shared in the cluster already when they come from the dashboard.
- **Hot-path impact:** None. The list is made when a config starts to apply and when the page asks.
- **Failure mode & rollback:** Without an answer the page shows less. Blocking, rules and the sync do not depend on it. Rolling back needs no migration, because nothing is stored on disk.
- **Threat model:**
  - *A secret reaches the page.* Only listed fields are shown, and AC-4 tests it with one secret of every kind. **Limit:** Caddy replaces `{$NAME}` before anybody sees the config. A secret that stands this way in a shown place, such as `root {$TOKEN}`, is shown. `{env.NAME}` stays a placeholder.
  - *Guessing a hidden value.* "Same" or "different" is told by a hash with the key of the cluster, so only a member could try values. A member already holds the shared logins and certificates.
  - *A hostile member sends a crafted list.* Sizes, paths and sources are bounded, the dashboard renders text only, and nothing is decided by it.
  - *Asking as a way to load a gateway.* Only members ask, and an answer is made from memory.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Go unit + race tests (`mise run test`, `mise run //gateway:test:race`)
  - [ ] Test with three gateways in one process, one of them with another Caddyfile
  - [ ] Dashboard checks (`mise run //dashboard:check`)
  - [ ] Independent review of the filter for secrets, by somebody who did not write it
- **Order:** the comparison, then the page, then the hints at the controls.
- **Living Feature Spec(s) to update:** `specs/features/cluster.md`, `specs/features/gateway-dashboard.md`
- **German user docs to update:** `docs/gateway/02-betrieb.md`, `docs/gateway/03-cluster.md`
- **ADRs created or superseded:** [ADR-0019](../adr/0019-settings-travel-for-display-only.md)

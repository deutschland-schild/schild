---
id: RFC-0175
title: Show which setting is in force on which gateway
status: accepted
tier: 3
area: gateway
issue: ""
pr: ""
updated: 2026-12-28
summary: A dashboard page that shows every setting with its value, where it comes from and on which gateway of a cluster it differs. The gateways exchange their settings for it, and secrets stay hidden.
---

# RFC-0175: Show which setting is in force on which gateway

## 1. Problem & Goal

A value in the Caddyfile is fixed. Without a line there, the value people set in the dashboard counts, and without that the default. A cluster shares the values of the dashboard, but each gateway has a Caddyfile of its own. When the Caddyfiles drift apart, one click in the dashboard has different effects:

```caddyfile
# web-1 has no line for crs, so the dashboard decides.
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

An operator sets the OWASP CRS to block. It blocks on web-1, and web-2 goes on detecting.

The cluster page says today that the configuration of web-2 differs. It does not say which setting, or what is in force there. Nothing says it at the switch. The checksum behind the hint covers the settings in `schild { … }` and `rules.d`. It leaves out the sites and the options of Caddy, so a `schild` block of a website that differs still reads as the same.

**Goal:** An operator sees for every setting what is in force, where it comes from and on which gateway it differs.

## 2. Scope & Non-Goals

- **In scope:**
  1. The comparison covers the sites and the options of Caddy.
  2. A page in the dashboard with all settings, the differences first. It works without a cluster too, with one column.
  3. A hint at a control in the dashboard when the change has no effect on another gateway.
- **Explicitly out of scope:**
  - Changing, distributing or repairing a Caddyfile. That stays with the deployment.
  - `runtime_overrides` and groups of websites.
  - The central dashboard for many gateways (RFC-0146 on `feat/lab-fleet-spec`). It can use the list of section 3.2 later.
  - The agent API and the integration API. Neither gets the list.

## 3. Proposed Behavior & Interfaces

- **Affected Feature Spec(s):** `specs/features/cluster.md`, `specs/features/gateway-dashboard.md`
- **Contracts / Schemas / OpenAPI:** `contracts/cluster.md` section 14, `contracts/api/client-dashboard.openapi.yaml`
- **CLI / Config / UI:** no new setting; the page "Was gilt wo" and the hints

### 3.1 What is compared

The message `config`, sent every 5 s, gets a field `sites`: a keyed hash (HMAC-SHA-256 under the hash key of the group) over the config of Caddy without `apps.schild`, `admin`, `storage` and `logging`. It is a field of its own next to `config`. A gateway of an earlier release sends none, and then nothing is concluded, so a rolling update raises no false hint. A gateway whose sites the operator wrote for a Caddy of their own sends none either, because Schild does not know them.

### 3.2 The list of a gateway

Each entry has these fields:

| Field | Content |
| --- | --- |
| `path` | `waf.crs.mode`; for a site its host, then the directive |
| `value` | the value in force, absent when `hidden` |
| `source` | `caddyfile`, `runtime` or `default` |
| `hidden` | the value is not shown |
| `digest` | HMAC under the hash key of the group, only with `hidden`, so that two gateways can say "same" or "not the same" |
| `per_node` | the setting may differ between gateways, for example `node_name` |

What has a value:

| Part | Shown |
| --- | --- |
| Settings in `schild { … }` | all, except the values of `export.otlp.headers` |
| `schild` blocks of the websites | all |
| Sites and options of Caddy | what is on the list below |
| `rules.d` | the names of the files, their content only as `digest` |

Caddy's part can hold secrets anywhere: a token of a DNS provider, a password hash, an `Authorization` header, a field of a plugin nobody here knows. So the code lists what is **shown**, and everything else is hidden: the hosts of the sites, listen addresses, upstream addresses of `reverse_proxy`, `trusted_proxies`, timeouts and sizes, `root`, the target and status of `redir`, and the names of encodings. In a URL the user, the password and the values of the query are hidden. A forgotten entry hides a harmless value, and never shows a secret one.

### 3.3 How the gateways exchange it

A gateway asks the others only when somebody opens the page or changes a setting that has the hint: `POST /mesh/v0/ask`, kind `settings`, over the mutually authenticated mesh. The answer is at most 512 KiB. The asker checks it like all input from outside, keeps it in memory for a minute and stores nothing. A gateway that does not answer within 2 s is shown as "nicht erreichbar", and one of an earlier release as "unbekannt".

**This narrows a decision.** `contracts/cluster.md` section 14 said "No configuration travels (D32)". From now on the settings travel for display. No gateway takes one over, and nothing is decided by them ([ADR-0019](../adr/0019-settings-travel-for-display-only.md)).

### 3.4 What it looks like

```text
Unterschiede (2)
  waf.crs.mode
    web-1   Sperren     Dashboard
    web-2   Erkennen    Caddyfile
  shop.example · basic_auth
    anders, Wert verborgen

Darf verschieden sein (1)
  node_name   web-1 / web-2

Überall gleich (178)
```

At a control: "Gilt nicht auf web-2, dort steht `detect` im Caddyfile."

### 3.5 In the code

A new module `schild.settings_in_force` owns the list, the exchange and the endpoint `GET /api/v0/settings-in-force`. Three interfaces get wider:

| What | Who sees it | Narrowest alternative |
| --- | --- | --- |
| The core tells every service that is a `modules.RecordsAppliedConfig`, not only one. | The new module gets the whole config of Caddy, secrets included. Today only `audit_log` does. | None: the new module needs the config itself. |
| `modules.SchildCore` gets `SitesDigest`, a hash of the sites and the options of Caddy. | every module; `cluster` compares with it | This is the narrow one: `cluster` never gets the config. |
| `modules.AppliedConfig` gets `WithDefaults`: the settings of the modules with their defaults. | the same three | Leave it out: the page then says "Vorgabe" without a value. |
| A new interface `settings_in_force.ProvidesSettings`: a module names its values that people can change while the gateway runs, each with its source. | `waf`, `behaviour`, `storage` and `agent_api` implement it. | None: only the module knows which of its values is in force. |

The new module filters the config when it arrives. It keeps the filtered list and never the config.

## 4. Acceptance Criteria

- **AC-1:** Given two gateways whose Caddyfiles differ only in the `schild` block of one website, when they compare, then each names the other as differing.
- **AC-2:** Given two gateways that differ only in the target of a `reverse_proxy`, the page shows both targets.
- **AC-3:** Given `crs { mode detect }` on web-2 only and `block` set in the dashboard, the page shows `block` from the dashboard on web-1 and `detect` from the Caddyfile on web-2, and the control on web-1 names web-2.
- **AC-4 (Secrets):** Given a Caddyfile with a DNS token, a password hash, an `Authorization` header, a password in a URL, a header of the export and a directive of an unknown plugin, none of these values is in an answer of the mesh, an answer of the dashboard API or a log. A difference in one of them is shown as a difference.
- **AC-5:** Settings that may differ between gateways raise no hint and stand in a section of their own.
- **AC-6:** Given a gateway of an earlier release, or one that does not answer, the page says so, shows the others and claims no equality.
- **AC-7:** Without a cluster the page shows one column, and no request leaves the gateway.
- **AC-8:** Every setting of the reference `docs/gateway/05-caddyfile.md` is in the list.
- **AC-9:** An answer that is too large, malformed or has unknown fields is refused, and the page stays usable.

## 5. Security, Privacy & Operations

- **Trust boundary & data minimization:** The list has internal addresses and paths. It goes to members of the cluster and to people signed in to the dashboard. Both exist today with the same trust. The allowlist of the config has IP addresses of people; they are shared in the cluster already when they come from the dashboard.
- **Hot-path impact:** None. The list is made when a config comes into force and when the page asks.
- **Failure mode & rollback:** Without an answer the page shows less. Blocking, rules and the sync do not depend on it. Rolling back needs no migration, because nothing is stored.
- **Threat model:**
  - *A secret reaches the page.* Only listed fields are shown, and AC-4 tests it with one secret of every kind.
  - *Guessing a hidden value from its digest.* The digest is keyed with the hash key of the group. A member could still try values, and a member already holds the shared logins and certificates.
  - *A hostile member sends a crafted list.* Sizes, paths and sources are bounded, the dashboard renders text only, and nothing is decided by it.
  - *Asking as a way to load a gateway.* Only members ask, and an answer is made from memory.

## 6. Verification & Documentation Plan

- **Test levels:**
  - [ ] Go unit + race tests (`mise run test`, `mise run //gateway:test:race`)
  - [ ] Test with three gateways in one process, one of them with another Caddyfile
  - [ ] Dashboard checks (`mise run //dashboard:check`)
  - [ ] Independent review of the filter for secrets, by somebody who did not write it
- **Order:** the comparison (3.1), then the page, then the hints at the controls. Each is one commit and useful alone.
- **Living Feature Spec(s) to update:** `specs/features/cluster.md`, `specs/features/gateway-dashboard.md`
- **German user docs to update:** `docs/gateway/02-betrieb.md`, `docs/gateway/03-cluster.md`
- **ADRs created or superseded:** [ADR-0019](../adr/0019-settings-travel-for-display-only.md)

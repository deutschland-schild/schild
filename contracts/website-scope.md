# Website scope (D110, MVP-34)

Which settings hold for one website, which hold for the gateway, and how the two meet in one request. **Partially built.** The maintainer decided the nine points of section 15 on 2026-11-28; the numbers marked "not measured" stand until a measurement. Built and served by the gateway: (1) `x-scope` in `config-schild`, vector set `website-scope`, and `contract/websites`; (2) `websites.<website id>.rules.<repository>.state` in `schild.yaml`; (3) website-scoped own IPs (`website_allowlist_v1`) and website-scoped manual blocks (`website_blocks_v1`), replicated across cluster nodes as v1 `settings` records and exposed via the integration API. General per-website settings, `behaviour.block_scope`, and v2 cluster records are not built yet. Feature spec: [FEAT-04](../specs/features/websites-and-scope.md).

**A setting, entry or block of one website never changes a decision on another website.** A gateway on which no website has a setting of its own decides as it does today.

## 1. Website

A website is what [`contract/websites`](../contract/websites/) derives at every load of the configuration: an id and its hosts. In ingress mode a request belongs to the website of the site block Caddy chose. In proxy mode, in a site block with neither a host nor a name, and in a named route while no website has a `name`, it belongs to the website its `Host` resolves to (`Resolve`).

- Every derived website has a scope of its own, also `default` and `_any`, and also a website that the monitoring does not track. The 32 tracked websites (`MaxTracked`) are a bound of the charts and never of this contract. `_other` is a sum of the monitoring and no website.
- A request that belongs to no website has gateway settings only, and matches entries of the operator only.
- The gateway resolves the website once, before the first list is asked (section 6).
- **The id is the key of everything a website holds.** In ingress mode the id is the `name` in `schild { name ... }`, or without one the first address of the site block. When the id of a website changes, or the website is removed, what was stored under the old id is out of force (section 9).

## 2. Scope of a setting

Every property of `config-schild` carries `x-scope`: `gateway` or `website`. A property without one takes the scope of the nearest property above it that has one. A test of the contract fails when a property has no scope (`contract/websites`, `Settings`).

A key of scope `website` has one of three kinds. **Value:** one value, and section 3 says which holds; a list such as `behaviour.presets` is one value, so a website has its own list or the list of the gateway. **Union:** the three `disabled_rules`; the list of a website adds to the list of the gateway, because a rule the gateway leaves out is in no WAF instance. **Items:** `behaviour.rate_limits`; every item names its website itself, and they are not below `websites.<website id>`. Own IPs are such items too. They are no key of `schild.yaml`: those of the config lie with the module `allowlist` of Caddy's JSON (RFC-0153).

The settings of the rule repositories are those of the Caddy module `schild.waf` (`apps.schild.modules.waf`). The keys below keep the prefix `rules.` for them, and the annotation `x-modules` of the schema has their scopes.

| Scope `website` | Key |
| --- | --- |
| Detect only | `detect_only` (new, section 4) |
| State of a rule repository | `rules.crs.state`, `rules.crowdsec.state`, `rules.local.state` |
| Single rules off | `rules.crs.disabled_rules`, `rules.crowdsec.disabled_rules`, `rules.local.disabled_rules` |
| Blocking threshold of the CRS | `rules.crs.inbound_anomaly_threshold` |
| Scenarios | `behaviour.scenarios.*` (mode and thresholds of the five scenarios) |
| Presets | `behaviour.presets`, `behaviour.preset_limits`, `behaviour.preset_limit_modes` |
| Rate limits | an item of `behaviour.rate_limits` with `site` (section 10) |
| Own IPs | an entry of the allowlist with `website` (section 5), no key of `schild.yaml` |
| Block page | `block_page.contact_url` (new) |

The keys of `behaviour` are no longer in `config-schild`: they are the settings of the module `schild.behaviour` in the Caddy config, under the same names. How a website sets them is open until this part is built.
Everything else has scope `gateway`. That includes: listeners, TLS, `ingress.*`, `upstream.*`, `rules.crs.paranoia_level`, `rules.crs.livewire_exception`, the updates of `rules.crowdsec`, `rules.local.dir`, `behaviour.distributed`, `behaviour.block_scope`, `behaviour.escalate_websites` and `behaviour.client_websites` (section 7), `waf.*`, `retention.*`, `audit.*`, `geo.*`, `cluster.*`, `monitoring.*`, `dashboard.*`, `bots.*`, `waiting_page.*`.

What is per website today stays as it is and gets no second form: access protection, maintenance, browser verification, crawler policy, rule exceptions.

**The paranoia level stays with the gateway** because it selects the rules that the one WAF instance loads. A website has no WAF instance of its own.

## 3. Website settings

- **In the file.** `websites.<website id>` in `schild.yaml` holds the keys of scope `website` under the same paths as for the gateway, e.g. `websites.shop-example.rules.crs.state: detect`. An id that no website has is a warning at the start and at every load, never an error: the Caddyfile and `schild.yaml` are changed one after the other.
- **At runtime.** What the dashboard or an API sets is an entry of the thing `website_settings_v1` in the key-value store (class `settings` of the group). The key of an entry is the website id and the path.
- **Which value holds**, first match: the website value set at runtime, the website value of the file, the gateway value set at runtime, the gateway value of the file, the default. A website without a value inherits. Taking the website value away ("wie Gateway") is one call. For a union the lists of all five add up.
- **What is set.** A call sets one key of kind value or union. A key of the gateway or a whole section is refused with 422 and the code `not_website_setting`, a key `schild.yaml` does not have with 422 and `unknown_setting`.
- **Lock.** `websites_locked` in `schild.yaml` lists paths of scope `website`. A locked path takes no website value at runtime, from no caller; the call is refused with 409 and the code `locked`, and the reading call says `locked: true`. A lock on a path holds for every key below it. A value that was set at runtime before the lock does not hold while the path is locked; a call that takes it away is not refused. A website value in the file is not touched by a lock: the file is the operator's.
- **Bounds.** At most 64 website values set at runtime per website. For the gateway: 20 000 in all (not measured; the number comes from the measurement with 500 websites).

## 4. Detect only and the rules of a website

- **`detect_only: true`** on a website: rule repositories, scenarios and rate limits detect on it and stop nothing. It reads like `detect` for every repository and `observe` for every scenario and limit of that website, whatever their own values are. It never weakens: the body limits, the refusal of a body that cannot be parsed, the evaluation time, the slots, access protection, maintenance, manual blocks and blocks of scope `gateway`.
- **State of a repository.** The gateway applies the state after the evaluation (`applyRules`), so one evaluation serves every website. Per website: `off`, `detect`, `block`. With `off` the rules of the repository do nothing on the website: no block, no event, no count. A repository the gateway has `off` is off on every website, whatever the website sets: the one WAF instance does not load its rules.
- **Blocking threshold.** The gateway compares the anomaly score of the evaluation with the threshold of the website. Assumption of this draft, to be confirmed by the builder: the score is at hand after the evaluation for every request, as it is for the request list.
- **A single rule off for a website** is rendered like a rule exception without a path on the hosts of the website (section 9). The rule is not evaluated there, so it adds nothing to the score. It counts in the cap of the website's exceptions.
- **A website may weaken the gateway value** (block to detect, a rule off) when the operator sets it: in the file, in the dashboard, with the CLI. A session of the integration API (MVP-35) may when its portal key allows that mechanism at the level `write`; at the level `stricter` it may only make a value stricter than the gateway value. The operator sets mechanism and level per portal key. These rights are the default of the key; one website may have rights of its own, set with the command on the host or through the agent API (scope `portal:write`). A path in `websites_locked` is refused for every key.

## 5. Own IPs

An entry of the allowlist has an optional `website`. Without one it is an entry of the operator and holds as today, with both levels.

| | Entry of the operator | Entry of a website |
| --- | --- | --- |
| Levels | `no_block`, `bypass_waf` | `no_block` only |
| Holds on | every website | its website |
| Automatic blocks, scenarios, rate limits | skipped | skipped on its website |
| WAF | evaluated; with `bypass_waf` skipped | always evaluated. What would have stopped the request is recorded as for an allowlisted request today |
| `own_networks` of access protection and maintenance | passes on every website | passes on its website only |
| Manual blocks | not blocked (as today) | blocked by a manual block of the gateway, which comes first (section 6); not blocked by a manual block of its website |
| Size | as today | IPv4 `/24` or smaller, IPv6 `/48` or smaller |
| Number | as today | at most 50 per website; a host name counts as one |

- A website entry with `bypass_waf`, with a larger network or as entry 51 is refused with 422 and the field named.
- An entry of a website that is gone is out of force (section 9).
- The event of a request that a website entry let through says `allowlisted: true` and names the scope `website`.

## 6. Order

Access protection and maintenance keep their place before everything else (D56). For the question "let through or stop before the WAF", the first match decides:

1. own IPs of the operator
2. manual blocks (operator, agent API)
3. own IPs of the website
4. manual blocks of the website
5. automatic blocks of the gateway
6. automatic blocks of the website

For `own_networks` of access protection and maintenance, an entry of the operator or an entry of this website passes.

## 7. Blocks

`behaviour.block_scope`: `gateway` (default, as today) or `website`. Scope of the key: `gateway`. A website cannot choose it.

With `website`:

- **Key.** Counters and automatic blocks are keyed by website and client. The client part stays as it is (IPv4 address, IPv6 `/64`).
- **Escalation.** A client with running automatic blocks on `behaviour.escalate_websites` websites at the same time (default 3, `0` never) gets a block of scope `gateway`. It is a block of its own with its own incident; it runs as long as the longest of the website blocks it came from. The incident names those websites to the operator only.
- **Manual blocks** of the operator and of the agent API (D42, D88) have scope `gateway`. A manual block may name a website instead (maintainer, 2026-11-28, for MVP-35): it holds on that website only, also with `block_scope: gateway`, never reaches the firewall, and takes a network of the size of a website entry (section 5). At most 50 per website. An own IP of the website comes before it, so a customer does not lock out their own office.
- **Event and incident** name the scope and, for scope `website`, the website. The block page of a website block is the one of today.
- **Unblock** ends the block of its incident. "Freigeben" of an address on a website ends the blocks of that client on that website. "Freigeben" by the operator without a website ends all, as today.
- **Released senders** (`ip_exceptions`) have an optional `website`. A release with one holds on that website; a release of the operator without one holds everywhere.
- **Firewall and edge** get blocks of scope `gateway` only. A client key that shares an address with an own IP of any website stays out of them, as for the allowlist today (D42), and is blocked in the gateway instead.
- **Bounded memory.** The tables keep their capacity (`CapacityClients`, `CapacityBuckets`, `CapacityBlocks`). Eviction never lifts a kept block. One client holds counters on at most `behaviour.client_websites` websites (default 8, not measured); what it sends to further websites is counted under one key of the gateway, so one sender cannot fill the table through 500 host names.

With `gateway` nothing of this section applies except the manual block of a website, and every existing vector stays unchanged.

## 8. Fair share

- **Waiting requests, body reads and WAF slots.** While requests of other websites wait, one website holds at most a share of each: half (not measured). A website that is alone may use all. The first build counts and reports what each website holds and what the share would have refused; it refuses nothing. The share is enforced after the measurement. The totals stay settings of the gateway.
- **Event store and request ring.** What one attacked website writes does not push out the newest rows of the others. A floor per website that has rows, of the cap divided by twice the number of such websites; measured with 100 websites.

## 9. A website that changes

- **Rule exceptions.** An exception is rendered with the hosts its website has now, at every load of the configuration. It no longer keeps the hosts of the moment it was set.
- **Gone.** When no website has an id, everything stored under that id is out of force at that load: settings, own IPs, released senders, rule exceptions, rules off, rate limits. Automatic blocks of that website end; they write no lift. It is kept 30 days and then deleted. In that time the dashboard lists what is out of force and the day it is deleted, to remove it earlier or to move it to another website; a website that comes back under its id within the 30 days has everything again, except the blocks. So a typing error in the Caddyfile destroys no setting, and no address stays stored for a website that is gone.
- **A host moves from A to B.** From that load on, the host has the settings of B. Nothing of A holds on it.
- **Caps of exceptions.** 50 per website. For the gateway: 2 000 in place of 256 today (not measured); the number comes from the measurement of the cost per request.

## 10. Rate limits

`site` of a rate limit names a website id and covers all hosts of that website.

- A value of today is a host name. It is read as the website of that host when that website has one host. When it has several, the value keeps its meaning (that host only), and the dashboard says so and offers to change it to the website.
- A new limit set in the dashboard or by an API names a website id.

## 11. Privacy

- Search and export of an address may name a website. The export of one website holds only rows of that website: events, incidents, blocks, own IPs and releases with that website. Rows without a website are not in it.
- Erasure of an address without a website stays as it is and reaches every website.
- No erasure for one website in the first version. A partly erased address is hard to explain, and the operator answers a request for erasure for the whole gateway.

## 12. Group

- **Records.** A block, an own IP, a release and a rule off with a website are records of version `v` 2: the data of version 1 with `website`, and for `incident_blocks` with `scope: website`. Everything without a website stays a record of version 1, byte for byte. Website settings are entries of the thing `website_settings_v1` in class `settings`.
- **An older node** keeps a record of version 2 unread (check 1 of [cluster.md](cluster.md) section 4), hands it on and counts it. It never reads a website block as a block of the gateway, and never a website entry as an entry of the operator.
- **Switched on by all.** A node writes no record of version 2 while a member of the group is of a build that does not read it. Until then `behaviour.block_scope: website` runs as `gateway`, a call that sets a website entry, release or setting is refused with 409 and the code `group_version`, and the group status names the members that hold it back. A member without a known `version` counts as old.
- **Escalation** counts the website blocks a node holds, its own and those of the group. Two nodes may both write the gateway block; they stand side by side, as two blocks of one client do today.
- **Lifts and erasure** work by the incident number and the address, as today.

## 13. Audit log

Every change of this contract writes an entry ([audit.md](audit.md)) with `website` set. New actions, to be added to `audit-actions.json` with the build: `website_setting.set`, `website_setting.clear`. Existing actions (`allowlist.add`, `allowlist.remove`, `block.lift`, `client.release`, `rule.set`, `rule_repository.set`, `behaviour.set`, `rate_limit.*`) carry the website when the change belongs to one. An entry of the escalation is `system`.

## 14. What enters other contracts with the build

Nothing of this is in a published contract before the build serves it (as for the audit log, D108).

- `config-schild`: the further keys of `websites`, `websites_locked`, `detect_only`, `block_page.contact_url`, `behaviour.block_scope`, `behaviour.escalate_websites`, `behaviour.client_websites`; `website` of an entry of the allowlist; the meaning of `rate_limits[].site`.
- `events`: scope and website of a block; scope of `allowlisted`.
- `cluster-record`: version 2 of `incident_blocks`, `allowlist`, `ip_exceptions`, `rule_decisions`; the thing `website_settings_v1`.
- Client dashboard API and agent API: `website` on own IPs, releases, blocks and incidents; reading and setting a website value with `inherited` and `locked`; the list of what is out of force (section 9).
- Vectors: `config-schild`, `events`, `cluster-record` gain cases. No existing vector changes.

Served since 2026-11-29:

- `config-schild`: `websites`, a map from website id to the keys of that website. The first keys: `rules.crs.state`, `rules.crowdsec.state`, `rules.local.state`. A key of scope website that the gateway does not serve yet is not in `websites` and is a schema error there. Go `config.Site.Websites`, `Site.RuleState`. Vectors `config-schild` valid 087 to 091, invalid 187 to 193.
- A request with no website has the state of the gateway. A website that says `schild off` in all its site blocks counts as none for the warning.
- A website with a repository `off` reads a request as a gateway that has not loaded its rules: no match, no points, no score, and the top message of an incident comes from the matches that stay.
- The rule test of the agent API answers with the state of the website it names.
- Client dashboard API and agent API: `RuleRepository.websites` lists the websites with a state of their own (`RuleRepositoryWebsite`: `website`, `state`, `effect`).
- Status of a website (`website-status`): the input `crs_state` is the state the website sets itself for the CRS, when it is in force. `off` gives the reason `crs_off`, `detect` gives `crs_detect`, both with the status attention. For such a website the baseline protection of its servers leaves the CRS state of the gateway out. `runs_on` stays what the server is.
- Not yet: the rule lists show the effect of a rule for the gateway. `Overview.baseline` and the metric of the baseline protection are those of the gateway.

In the contract since 2026-11-29, served by nothing:

- `config-schild`: `x-scope` on the keys of today. An annotation: it changes nothing a file may hold.
- Vectors: the set `website-scope` ([website-scope.schema.json](website-scope.schema.json)), one decision per input, named by `op`: `scope` (section 2), `value` and `set` (section 3), `decide` (sections 5 and 6), in Go and Python.
- Go: `contract/websites` with `SettingOf`, `Settings`, `Value`, `CheckSet`, `Locked`, `Decide`.

## 15. Decided by the maintainer (2026-11-28)

1. **File and runtime (section 3).** Website values may stand in `schild.yaml` (`websites.<id>`) and be set at runtime; the runtime value comes first, as for gateway values.
2. **Lock (section 3).** A lock is set in `schild.yaml` only.
3. **Weakening (section 4).** First decided as never; changed on the same day: the operator sets per portal key which mechanisms a session may set and whether it may only make them stricter or also weaker. Everything the operator can set for one website can be allowed.
4. **Manual block (sections 5, 6).** A manual block comes before an own IP of a website.
5. **Escalation (section 7).** 3 websites, and counters on 8 websites per client, as start values. Both are settings and not measured.
6. **Fair share (section 8).** Half as the start value. The first build measures and reports only; the share is enforced after a measurement.
7. **Gone (section 9).** Out of force, kept 30 days, then deleted.
8. **Erasure (section 11).** For the whole gateway only in the first version.
9. **Mixed versions (section 12).** `block_scope: website` runs as `gateway` until every member is updated; no node refuses to start.

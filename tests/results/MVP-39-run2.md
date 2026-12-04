# MVP-39 run 2: blocks that a scenario sets itself, on eight gateways

Measured on 2026-12-04 by a measuring agent that built neither the gateway nor the lab setup. The spec is [MVP-39](../specs/MVP-39-cluster-cloud-lab.yaml). The cluster is judged against `must` and `kill_if` of [MVP-27](../specs/MVP-27-ha-group.yaml), against [MVP-17](../specs/MVP-17-behaviour-and-rate-limits.yaml) and against the thresholds of the operator guide [docs/gateway/01-funktionen.md](../../docs/gateway/01-funktionen.md), section "Szenarien und Limits". A human decides whether a kill clause is hit. This report says what was seen.

- Result file: [MVP-39-run2.json](MVP-39-run2.json). Every check with what it saw: [MVP-39-run2-checks.md](MVP-39-run2-checks.md). Raw results of the scenarios: [MVP-39-run2/](MVP-39-run2).
- Scenarios: [tests/testlab/measure/cluster-cloud/scenarios](../testlab/measure/cluster-cloud/scenarios), `c11` to `c17` and `learning`. Seed 39.
- 86 checks were judged: 82 pass, 4 fail. Other checks are measurements (`number`) or things seen (`info`).

[Run 1](MVP-39-run1.md) measured blocks that were set through the dashboard API. It did not measure blocks that schild sets by itself, because a fresh gateway only observes for 14 days. This run measures them, with real blocks.

## The intervention: the learning period was ended by hand

**No operator would do what this run did.** A scenario blocks only 14 days after the first start of a gateway. I looked for a supported way to end that period on the released binary and found none:

- `behaviour.distributed.learning_days` takes no value under 14 (the schema of `schild.yaml`).
- No command of `schild` and no call of the dashboard API or the agent API changes the first start.
- `profile: test` blocks nothing at all.
- The source has a function that moves the first start (`SetInstalledAt`, "tests, migrations"). Nothing in a release build calls it.

So `scenarios/learning.py end` did this on every gateway: stop schild, set the stored first start back by 15 days, start schild. The first start is the value of the key `installed_at_v1` in the table `kv` of `/var/lib/schild/schild.db` (SQLite). It is a time as RFC 3339 text, stored as a blob, kept per gateway and never shared with the cluster. The script wrote it as the user `schild`. It moved no clock of a server.

| | |
| --- | --- |
| Value before, on all eight | `2026-12-04T15:14:43Z` |
| Value after, on all eight | `2026-11-19T15:18:59Z` |
| schild down on all eight at once | 15.3 s |
| Ready after the start | 2.0 s |
| `learning_until` of `GET /behaviour/settings` after it, on all eight | `2026-12-03T15:18:59Z`, in the past |
| Members every gateway sees after it | 8, all `ok`, group `active` |

**That a fresh cluster cannot test its scenario blocks in a supported way is itself a finding.** An operator who wants to see a real block before the 14 days are over has no way to do it. The same value also names the event store of a gateway towards the cluster (`contracts/cluster.md`, per-node settings). This run did not check what the change does to events that the other gateways held from before.

## What was measured, and on what

| | |
| --- | --- |
| Under test | the released package `schild` 0.1.0-alpha.11 from the apt channel `alpha`, the same binary on every gateway (SHA-256 `56e12759...13d77`, the one of run 1). No development build |
| Gateways | 8 cloud servers, each 4 shared vCPUs and 8 GB of memory (7 752 MiB), Debian 13, x86-64 |
| Load clients | 2 cloud servers, each 4 shared vCPUs and 8 GB. `load-1` runs the scenarios. `load-2` is the client of the one case through the balancer |
| Application | 1 cloud server, 2 shared vCPUs and 4 GB. It is in the path here: it answers the sign-ins with 401 and the missing pages with 404 |
| Balancer | 1 load balancer of the hoster, type lb11, TCP mode, round robin, PROXY protocol on port 443 |
| Cluster | set up by the lab role as the guide says, as in run 1. Scenario modes and thresholds are the factory values |

The lab stood from 15:11:49 to 15:47:50 UTC, 36 minutes.

How the scenarios measure:

- **A test client** is a visitor address of 198.18.0.0/15 that `load-1` names in a PROXY header. Each request goes on a new TLS connection straight to a gateway over the private network.
- **"Spread"** sends each request to the next gateway in turn, as the round robin of a balancer deals out connections. Each gateway sees at most its share. **"One gateway"** sends every request of a client to the same gateway. It is the baseline.
- **The traffic** is harmless and goes to the lab's own application. A failed sign-in is `POST /login` with a user name and a wrong password, answered with 401. A missing page is `GET /missing/<client>/page-<n>`, answered with 404. No attack payload, no scanner path, no tool of `tests/adversaries`.
- **The time of a block.** While a client sends, `load-1` asks every gateway for the client's address on kept connections, every 2 ms for 2.5 s after each request. The first 403 of a gateway is the moment it refuses the client. The time runs from the moment the client sends the request that crossed the threshold. So it holds the request itself (4 to 18 ms), the decision and the way to the other gateways.
- All times are on the clock of `load-1`.

Not measured: the scenario "Wiederholte Angriffsversuche" (two WAF rules). It needs requests that match WAF rules, and this run sent none.

## The most important results

1. **The cluster detects behaviour that no single gateway sees.** 5 failed sign-ins in 15 s, one on each of five gateways: all 20 clients were blocked after the fifth. The same with missing pages and with user names. 90 of 90 clients that crossed a threshold spread over the gateways were blocked, and each block was real: every gateway answered 403 with the page "Kurze Pause".
2. **A block that a scenario sets acts on all eight gateways as fast as a block set by the API.** From the crossing request to the refusal by each gateway: 255 ms at p95 for sign-ins, 255 ms for user names, 142 ms for missing pages. The slowest of 720 took 320 ms. Run 1 measured 251 ms at p95 for blocks set through the API.
3. **Spread costs at most what `must` of MVP-27 allows.** Slow clients were blocked at the threshold or one request after it. Fast clients got 7 to 9 sign-ins answered at five a second (threshold 5) and 25 to 34 pages at twenty a second (threshold 20). That is 0.4 to 0.8 s and 0.25 to 0.7 s of their rate over the threshold.
4. **A lift on another gateway works for these blocks as for API blocks.** 30 lifts, each made on another gateway than the one that decided: every gateway let the client in within 492 ms.
5. **The block ladder is the cluster's, not a gateway's.** A first block lasts 900 s on all eight and ends on all eight within 0.95 s after its listed end. A repeat gets 3 600 s on all eight, also when another gateway decides it. A gateway killed with `kill -9` refused all 85 running scenario blocks at its first ready answer.
6. **"Ausprobieren von Zugangsdaten" does not count to 10.** 27 of 50 clients were blocked after 9 different user names, one under the threshold of the guide. 6 of 10 control clients that stopped at 9 names were blocked. Others were blocked only after 11 or 12 names. This happens on one gateway as well as spread, so the cluster is not the cause.

Four checks failed:

- **13.11, 13.21** Clients were blocked after 9 user names (threshold 10), and on one gateway two clients only after 12.
- **13.90** 6 of 10 control clients that stayed one under the threshold were blocked.
- **1.06b** Every gateway shows the notice `cluster_config_drift`, as in run 1.

## A. Control before the learning period ends (c11)

Three clients sent 8 failed sign-ins each, one every 3 s, spread over the gateways. One client asked for 30 missing pages, ten a second. All gateways were in their learning period (`learning_until` 2026-12-18).

| Check | Result |
| --- | --- |
| No gateway refuses a client, during its requests or 5 s later. No gateway lists a block | pass |
| Every gateway lists a hit for every client: action `observe`, would have blocked, reason `learning` | pass |

- The first hit of a sign-in client names the count 5 at its fifth request. So the cluster's count is right in the learning period too.
- Every gateway lists the same hits (`GET /behaviour/hits`). A hit made on one gateway is on all eight.
- **One client makes several "would have blocked" hits.** Each gateway reports its own hit when a request of the client reaches it after the threshold. A sign-in client got 4 hits for its requests 5 to 8 (counts 5, 6, 7, 8). The page client got 8 hits, one per gateway. On a single gateway the same client gets one hit in 5 minutes. An operator who reads the list in the learning period sees more hits than clients.
- The counters `hits_24h` and `would_block_24h` of `GET /behaviour/settings` differ from gateway to gateway: 0 to 3 for the sign-ins, while the list of hits is the same on all. A gateway counts only its own hits there.

## B. Real blocks after the learning period

### Passwort-Raten: 5 failed sign-ins in 1 minute (c12)

Each client uses one user name of its own.

| Group | Clients | Blocked | Sign-ins answered before the block (threshold 5) | Bound of MVP-27 | ms until each of the 8 refuses: n / min / p50 / p95 / max | ms until the last of the 8, per client: p50 / p95 / max |
| --- | --- | --- | --- | --- | --- | --- |
| Spread, one every 3 s | 20 | 20 | 5 for all 20 | 6 | 160 / 5.5 / 73.1 / 254.8 / 319.8 | 80.8 / 256.8 / 319.8 |
| Spread, one a second | 10 | 10 | 5 for all 10 | 6 | 80 / 6.1 / 227.8 / 264.7 / 302.6 | 230.4 / 302.6 / 302.6 |
| Spread, five a second | 10 | 10 | 7 (4 clients), 8 (4), 9 (2) | 10 | 80 / 5.6 / 156.9 / 250.7 / 252.0 | 160.4 / 252.0 / 252.0 |
| One gateway, one every 3 s | 20 | 20 | 5 for all 20 | 6 | 160 / 5.0 / 159.4 / 224.9 / 411.9 | 169.9 / 278.9 / 411.9 |
| Control: 4 sign-ins, spread | 3 | 0 | 4 | | not refused by any gateway, not listed | |

- At one sign-in every 3 s, each gateway saw exactly one sign-in of a client before the fifth. The gateway that got the fifth decided the block, in all 20 cases.
- The seven other gateways follow 66 ms at p50 and 246 ms at p95 after the first refusal (n 140). On one gateway as the origin it is 157 ms and 246 ms.
- At five a second the count of the other gateways arrives late, so a client gets 2 to 4 sign-ins more. The bound of `must` is one second of its rate, which is 5 more.
- The slow rule of the scenario (30 in 1 hour) was not measured.

### Ausprobieren von Zugangsdaten: 10 different user names in 10 minutes (c13)

Each client sends one failed sign-in every 20 s, each with another user name. At this pace "Passwort-Raten" does not count 5 in a minute, so the block is the one of this scenario. All clients ran at the same time, 2 s apart.

| Group | Clients | Blocked | User names answered before the block (threshold 10) | ms until each of the 8 refuses: n / min / p50 / p95 / max | ms until the last of the 8, per client: p50 / p95 / max |
| --- | --- | --- | --- | --- | --- |
| Spread | 20 | 20 | 9 (14 clients), 10 (5), 11 (1) | 160 / 6.6 / 51.9 / 254.5 / 269.6 | 100.3 / 257.6 / 269.6 |
| One gateway | 20 | 20 | 9 (7 clients), 10 (7), 11 (4), 12 (2) | 160 / 7.0 / 52.6 / 245.9 / 252.1 | 91.7 / 248.9 / 252.1 |
| Control: 9 user names, spread | 10 | **6** | 9 | | |

**Failed checks 13.11, 13.21 and 13.90.** The block came after 9 different user names for 27 of the 50 clients. The hit of such a block says "count 10, threshold 10" while the client had sent 9 names. Six of ten clients that stopped at 9 names were blocked for 15 minutes on all eight gateways. On one gateway, 6 of 20 clients were blocked only after 11 or 12 names.

- The cluster is not the cause: the baseline on one gateway shows the same.
- What I read in the source, without proving it by a changed build: the scenario does not keep the names. It estimates their number with a sketch of 64 registers (`gateway/internal/behaviour/sketch.go`) and rounds the estimate. Nine names in nine different registers give 9.7, which rounds to 10. Two names that fall into the same register count as one, so some clients need 11 or 12 names. The shares seen fit that reading: 9 names fall into 9 different registers in about 56 % of the cases, and 27 of 50 clients were blocked after 9.
- The guide says "10 verschiedene Benutzernamen in 10 Minuten". Seen: 9 to 12.
- This touches the default threshold of MVP-17. It touches no kill clause as it is worded. A human decides.

Also seen: the site-wide part of the scenario reported hits with action `observe` and reason `site_scope` (more than 50 different names on the website in 10 minutes). The 50 test clients caused them. They block nobody.

A first try of c13 is in the raw results as `c13-first-try*`. It is not in the checks. See "What went differently".

### Suche nach Schwachstellen: 20 different paths with 404 in 1 minute (c14)

| Group | Clients | Blocked | Pages answered before the block (threshold 20) | Bound of MVP-27 | ms until each of the 8 refuses: n / min / p50 / p95 / max | ms until the last of the 8, per client: p50 / p95 / max |
| --- | --- | --- | --- | --- | --- | --- |
| Spread, two a second | 20 | 20 | 21 for all 20 | 22 | 160 / 4.6 / 78.8 / 141.9 / 145.8 | 93.3 / 142.8 / 145.8 |
| Spread, twenty a second | 10 | 10 | 25 to 34, p50 27 | 40 | 80 / 5.0 / 195.2 / 260.0 / 267.7 | 198.0 / 267.7 / 267.7 |
| One gateway, two a second | 20 | 20 | 20 for all 20 | 22 | 160 / 4.9 / 138.4 / 236.6 / 266.3 | 188.5 / 254.6 / 266.3 |
| Control: 19 pages, spread | 3 | 0 | 19 | | not refused by any gateway, not listed | |

- Spread at two requests a second, every client got exactly one page more than the threshold. The hit says "count 21". The count of the gateway before had not arrived yet when the 20th request came. That is inside the bound.
- Known scanner paths count fivefold. They were not asked for and not measured.

### What a blocked client gets, and what a gateway lists

Checked for two clients per scenario on every gateway, and for the listing on every blocked client.

- **The answer:** 403, `Content-Type: text/html`, `Cache-Control: no-store`, `Retry-After` with the seconds left, the header `X-Schild-Incident`, and the page with the title "Kurze Pause für deine Adresse" and the incident number. The same from all eight gateways.
- **The list** (`GET /blocks`): all 150 blocked clients of c12 to c14 were listed by all eight gateways with the same incident, the same scenario as the reason (`login_bruteforce`, `credential_stuffing`, `path_probing`), the same deciding gateway (`node`), level 1, 900 s and the same end. The deciding gateway was the one that got the crossing request, in all 150 cases. `node_self` is true on that gateway only.
- No client had two incidents. The contract allows two gateways to block one client at the same moment under two numbers. It did not happen in 150 blocks.
- **The hit** (`GET /behaviour/hits`): one hit per block, action `block`, with the incident, listed by all eight gateways.
- The guide says 15 minutes for the first block. Seen: 900 s.

### A lift on another gateway (in c12, c13, c14)

Ten blocks per scenario were lifted with `POST /incidents/<n>/unblock`, each on a gateway drawn with the seed that had not decided the block.

| Scenario | ms from the call until each of the other 7 lets the client in: n / min / p50 / p95 / max | Slowest gateway per lift, max |
| --- | --- | --- |
| Passwort-Raten | 70 / 61.8 / 200.8 / 488.3 / 492.4 | 492.4 |
| Ausprobieren von Zugangsdaten | 70 / 59.5 / 239.0 / 373.4 / 379.9 | 379.9 |
| Suche nach Schwachstellen | 70 / 19.0 / 236.7 / 337.1 / 339.1 | 339.1 |

- Every lift answered 200 at the first call. The gateway the lift was made on let the client in after 6 to 24 ms.
- 3 s after the last lift no gateway listed a lifted client, and every gateway counted the same number of blocks.
- Run 1: 503 ms at p95 for lifts of API blocks.

### The end of a block, and the repeat (c15)

Eight clients of c12 stayed blocked. `load-1` asked every gateway for them every 2 ms from 4 s before the end the gateways list (`until`).

| | |
| --- | --- |
| ms from `until` until each of the 8 gateways lets the client in (n 64) | min 308.5, p50 661.4, p95 906.2, max 949.3 |
| Let in before the end | none |
| Listed 2 s later | by no gateway |
| The repeat: the same clients cross the threshold again, spread | 8 of 8 blocked after 5 sign-ins, last gateway after 255 ms at most |
| The second block, as every gateway lists it | level 2, 3 600 s, the same on all eight |

- A block ends 0.3 to 0.95 s after the second the list names. `until` is a whole second, and the clocks of `load-1` and the gateways are kept by chrony.
- The second block was decided by another gateway than the first for all 8 clients. It still got level 2. So a gateway knows the step of a block that another gateway decided.
- A test of the scenario on four other clients gave the same: 215 to 744 ms after the end, level 2 and 3 600 s at the repeat (`c15-c12-quick.json`).
- The guide says 1 hour at a repeat. Seen: 3 600 s. The later steps (4 and 24 hours) were not measured.

### `kill -9` while scenario blocks run (c16)

85 blocks of scenarios ran: 73 of "Ausprobieren von Zugangsdaten" at level 1 and 12 of "Passwort-Raten" at level 2. `gw-5` had decided 11 of them itself. Its schild process got SIGKILL.

| Check | Result |
| --- | --- |
| systemd starts it again and it is ready | 7.11 s after the kill (503 from 5.83 s) |
| At its first 200 it refuses every one of the 85 clients | 85 of 85, the 11 of its own included |
| 3 s later it lists every block as before: incident, scenario, deciding gateway, level, duration, start, end | 85 of 85 |
| The next gateway refuses all 85, every gateway counts 85 blocks | pass |
| Every gateway sees 8 members, all `ok` | pass |

A block of 15 minutes or 1 hour is not written to the gateway's own database. It came back from the cluster before the gateway was ready. This touches the kill clause "a lost, empty or returning member deletes or weakens access state on another": the returning gateway took the blocks, its own too, and no other gateway lost one.

### One client through the balancer (c17)

`load-2` sent failed sign-ins to the website through the public address of the balancer, one every 3 s, each on a new connection. The gateways saw the address of `load-2`. Nothing else used `load-2` in this run.

| Check | Result |
| --- | --- |
| Before: 8 requests through the balancer | all 200 |
| Sign-ins answered before the block | 5, the sixth got 403 and "Kurze Pause" |
| Every gateway lists one block for the address, the same on all | `login_bruteforce`, level 1, 900 s, net class `hosting`, decided by `gw-5` |
| 16 requests through the balancer, new connections | all 403 with the page |
| Lift on `gw-8`, then 16 requests 1.5 s later | all 200, no gateway lists the block |

One client, one sample. It shows that the path through the balancer behaves as the path with the PROXY header of the scenarios.

## C. Against run 1 and against MVP-27

| | Run 1, block set by the API | Run 2, block set by a scenario |
| --- | --- | --- |
| Each gateway refuses, p95 | 251 ms (the other seven, from the API call) | 255 ms sign-ins, 255 ms user names, 142 ms pages (all eight, from the crossing request, spread) |
| Slowest | 257 ms of 392 | 320 ms of 720 spread, 412 ms of 480 with one gateway |
| Lift on another gateway, p95 / max | 503 / 523 ms | 488 / 492 ms, 373 / 380 ms, 337 / 339 ms |
| Not followed by a gateway | none | none |

- **`must` of MVP-27 "a block set on one node acts on every reachable gateway within 1 s at p95":** seen 142 to 265 ms at p95 in every group. No gateway took longer than 412 ms for any of 1 200 refusals.
- **`must` "a limit of n lets a client pass at most n plus what the nodes take in one second at that rate", and the note of `contracts/cluster.md` that a scenario fires on the first node that sees a request after the sum is over its threshold:** every client of c12 and c14 stayed inside the threshold plus one second of its rate.
- **The thresholds of the guide:** right for "Passwort-Raten" (5). One request late for "Suche nach Schwachstellen" when spread at two a second (21). Not right for "Ausprobieren von Zugangsdaten" (9 to 12).
- **Kill clause "a lost, empty or returning member deletes or weakens access state on another":** c16 looked at it. Seen: nothing lost.
- **Kill clause "any request waits for a peer or fails because of one":** not looked at by a load in this run. No request of a scenario failed: every answer was 401, 404 or 403.

## Surprises

- "Ausprobieren von Zugangsdaten" blocks after 9 names in more than half of the cases.
- In the learning period one client makes up to one "would have blocked" hit per gateway.
- The polling of the measurement crossed the threshold of "Aggressives Abrufen" (120 page views a minute), which only observes from the factory. Its hits in the lists come from the measurement. They carry action `observe` and "would have blocked".
- A block ends up to a second after the time the list and the page name.
- `schild cluster status` printed "Blocks of the group that run: 0" while every gateway counted 85 running blocks (`state-after.json`). Run 1 reported this as failed check 2d.06.
- The setup took 3.5 minutes for eight gateways. Run 1 needed 12 on a slow line.

## What was not measured, and why

- **"Wiederholte Angriffsversuche"** (two WAF rules in a minute): it needs requests that match WAF rules.
- **"Aggressives Abrufen"** as a block: it observes from the factory, and the task named three scenarios.
- **The slow rule of "Passwort-Raten"** (30 in 1 hour), scanner paths that count fivefold, the block steps of 4 and 24 hours, and the steps for addresses of data centres beyond the first.
- **A scenario block through the balancer with many clients.** One client was measured (c17).
- **Scenario blocks under load.** No load ran. Run 1 measured API blocks under 2 000 requests a second.
- **Detection while a gateway is down or cut off**, and a client whose requests a balancer deals out by least connections.
- **False positives.** No legitimate traffic was replayed. The 6 blocked control clients of c13 are test clients one under the threshold.
- **What the change of the first start does to the event stores** the other gateways held.
- **Repeats.** Every scenario ran once. c15 and c12 have a small second sample from the test of the scenario.
- The polling has a pause of 2 ms. Eight to sixteen polling threads ran at a time, so a time is exact to a few milliseconds.

## What went differently than planned

- **A crash of my scenario and a wrong address plan, corrected.** The first c13 stopped in a check with a missing field after its clients had finished, so its rows were not saved. Four of its 43 clients also used addresses that my own test of c12 had blocked before, and were refused at their first request. I fixed both, gave the test runs address ranges of their own, raised the control group from 3 to 10 clients and ran c13 again with new addresses. The run in the tables is the second. What the first try showed is the same finding: 9 of 18 spread clients blocked after 9 names, 1 of 3 control clients blocked (`c13-first-try.log`, `c13-first-try-salvage.json`).
- **The block page read as empty at first.** The page comes without a length and with chunked encoding. My reader took its body for empty, in the test of c12 only. Corrected before the full runs.
- `scenarios/run.sh detach` started the chain on `load-1` and then did not return on the starting machine. I ended the local SSH process. The chain ran on.
- I extended the lab application in a commit of its own: `POST /login`, `/signin` and `/api/login` answer 401, and `/missing/...` answers 404. Every other path answers 200 as before.
- c1 of run 1 ran again at the end for the facts of the lab. Its failed check 1.06b is the one of run 1.

## Cost

The lab stood for 36 minutes: 11 servers (10 with 4 shared vCPUs, 1 with 2) and one load balancer. The hoster bills by the started hour, so the run cost 11 server hours and 1 balancer hour, about 0.61 EUR before tax by the prices `up` read from the API, plus the public IPv4 addresses. `run.sh delete` ended with exit 0. Its last task reports that nothing carries the label of the run any more: 0 servers, 0 load balancers, 0 networks, 0 firewalls, 0 placement groups, 0 SSH keys, 0 addresses, 0 volumes.

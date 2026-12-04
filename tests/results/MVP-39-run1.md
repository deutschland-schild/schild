# MVP-39 run 1: eight gateways behind a hoster's load balancer, first measurement

Measured on 2026-12-04 by a measuring agent that built neither the gateway nor the lab setup. The spec is [MVP-39](../specs/MVP-39-cluster-cloud-lab.yaml). The cluster is judged against `must` and `kill_if` of [MVP-27](../specs/MVP-27-ha-group.yaml) and against the operator guide [docs/gateway/03-cluster.md](../../docs/gateway/03-cluster.md). A human decides whether a kill clause is hit. This report says what was seen.

- Result file: [MVP-39-run1.json](MVP-39-run1.json). Every check with what it saw: [MVP-39-run1-checks.md](MVP-39-run1-checks.md). Raw results of the scenarios: [MVP-39-run1/](MVP-39-run1).
- Scenarios: [tests/testlab/measure/cluster-cloud/scenarios](../testlab/measure/cluster-cloud/scenarios). Seed 39.
- 41 checks were judged: 39 pass, 2 fail. Other checks are measurements (`number`) or things seen (`info`).

## What was measured, and on what

| | |
| --- | --- |
| Under test | the released package `schild` 0.1.0-alpha.11 from the apt channel `alpha`, the same binary on every gateway (SHA-256 `56e12759...13d77`). No development build |
| Gateways | 8 cloud servers, each 4 shared vCPUs and 8 GB of memory (7 752 MiB), Debian 13, x86-64, one spread placement group |
| Load clients | 2 cloud servers, each 4 shared vCPUs and 8 GB |
| Application | 1 cloud server, 2 shared vCPUs and 4 GB. It is not in the path of the load (see below) |
| Balancer | 1 load balancer of the hoster, type lb11 (10 000 connections), TCP mode, round robin, PROXY protocol on port 443, health check every 3 s on `/.schild/readyz` over TLS |
| Network | one private network. The scenarios run on `load-1` inside it |
| Cluster | set up by the lab role as the guide says: one `schild.yaml` but for `cluster.listen` and `listen.health`, one secret file, `name_from_host` |

The lab was built with `SCHILD_LAB_GATEWAYS=8 SCHILD_LAB_LOAD_CLIENTS=2` and default server types. It stood from 14:02:31 to 14:49:30 UTC, 47 minutes.

How the scenarios measure:

- **As a visitor.** `load-1` opens a TLS connection to the website port of a gateway and names a visitor address in a PROXY header. The addresses come from 198.18.0.0/15. The requests ask `/self/...`, a path the lab website answers itself behind `import schild`. So the Python application of the lab does not limit a number in this report.
- **As the operator.** Blocks are set and lifted through the dashboard API of a gateway (`POST /api/v0/blocks`, `POST /api/v0/incidents/<n>/unblock`), reached from `load-1` through an SSH port forward. No block was provoked by an attack.
- **Through the balancer** a gateway sees two visitor addresses, those of the two load clients. This does not change how requests are spread, because the balancer deals out TCP connections and not addresses. It does mean that everything schild counts per client (limits, scenarios, the block of one address) saw two clients. The load set no block (check 3.62). The gateways were in the 14 days after the installation in which scenarios only observe, so this run says nothing on what behaviour detection does to a client with 15 000 requests a second.
- All times are taken on the clock of `load-1`.

## The five most important results

1. **A block set on one gateway is refused by the seven others after 123 ms at p50 and 251 ms at p95. The slowest of 392 took 257 ms.** A lift made on another gateway takes 320 ms at p50, 503 ms at p95 and 523 ms at most. Both are inside the bound of MVP-27 (1 s at p95) and faster than "etwa eine Sekunde" of the guide.
2. **No block was lost and none stayed.** 400 blocks lifted on another gateway 0.2 to 1.0 s after they were set left nothing 5 s later (case N1 of MVP-27). 7 800 blocks set at 10, 50 and 200 a second on one gateway arrived on all eight, complete at most 0.63 s after the last call. A gateway killed with `kill -9` while blocks were set refused every block at its first ready answer.
3. **The balancer spreads evenly.** Every gateway held exactly one eighth of the connections in every step. The share of the requests lay between 12.47 % and 12.54 % up to 22 000 requests a second.
4. **Throughput: 30 400 requests a second through the balancer and 36 400 straight to the gateways, without one failed request.** Through the balancer the latency rises from 16 000 requests a second on (p95 10.7 ms against 2.5 ms at 12 000). With more connections the throughput through the balancer falls to 20 700 while the gateways stay at 70 % busy. So above about 16 000 requests a second the lb11 was the limit, not the gateways.
5. **A killed gateway costs the requests on its open connections and nothing else, but it gets almost no traffic after its return.** One gateway killed: 31 failed requests of 440 247. Three at once: 109 of 440 248. No new connection failed while they were down. After the start the gateway was back in the pool within 8 s, and its share stayed at 0.12 % instead of 12.5 % for the 68 s measured, because clients with kept connections do not come back to it.

Two checks failed. Both are about what a gateway shows, not about what it does:

- **1.06b** Every gateway shows the notice `cluster_config_drift` and the state `degraded` on its start page, in a cluster set up as the guide says.
- **2d.06** `schild cluster status` says "Blocks of the group that run: 0" while 9 252 blocks run.

## c1 Setup

`up` with eight gateways ran in one call and ended without an error. No defect of the setup showed at this size. It took 12 minutes. About 5 of them went into the copy of two binaries from the starting machine, whose line was slow.

| Check | Result |
| --- | --- |
| Every gateway answers 200 on `listen.health` and on `/.schild/readyz` of the website port | pass |
| The same package on every gateway | pass |
| `schild cluster status` on every gateway lists eight members by host name (`gw-1` to `gw-8`), all `ok` | pass |
| The dashboard login set on `gw-1` works on every gateway | pass |
| `GET /group` on every gateway: `group`, `active`, eight members, clock difference at most 3 ms | pass |
| 48 HTTPS requests through the balancer: all 200 | pass |
| No notice on the start page of a gateway | **fail** |

**Failed check 1.06b.** `GET /overview` of every gateway answers `baseline.state: degraded` with the reason `cluster_config_drift`. `GET /group` on `gw-1` shows `config: differs` for all seven other members. The shared state (blocks, settings, access, logins) reads `same` for all. In this setup `schild.yaml` differs between gateways in two keys: `cluster.listen` and `listen.health`, each with the private address of the server. The guide says the comparison leaves out `node_name`, `cluster.name`, `cluster.listen` and `cluster.advertise`. So `listen.health` is the one key left that differs. I did not prove that it is the cause by changing it. If it is, an operator who follows the guide and binds `listen.health` to a private address gets a permanent notice on every gateway. The guide does not name `listen.health` yet.

Seen and not judged:

- A client that sends a PROXY header itself through port 80 of the balancer (which runs without the PROXY protocol) gets 400. A request without the header gets the redirect 308.
- systemd restarts a killed process after 5 s (`Restart=on-failure`, `RestartSec=5s` of the packaged unit).

## c2 Blocks across the cluster

### c2a One block, one lift

56 blocks, 7 set on each gateway in turn. `load-1` asks every gateway for the address every 2 ms on a kept connection. The time runs from the moment the API call is sent to the first 403 of each gateway. A control address that nobody blocked was never refused in 2 s of the same polling (2a.01). The lift is made one second later on another gateway, drawn with the seed, and the time runs to the first 200.

| Milliseconds | n | min | p50 | p95 | p99 | max |
| --- | --- | --- | --- | --- | --- | --- |
| Block: each of the other seven gateways refuses | 392 | 6.3 | 122.5 | 250.8 | 254.2 | 256.5 |
| Block: the last of the other seven refuses, per block | 56 | 14.1 | 130.0 | 252.5 | 255.6 | 256.5 |
| Block: the gateway it was set on refuses | 56 | 1.5 | 3.8 | 5.4 | 5.5 | 5.9 |
| Lift: each of the other seven lets the address in | 392 | 10.3 | 320.2 | 502.9 | 516.4 | 523.1 |
| Lift: the last of the other seven lets it in, per lift | 56 | 17.3 | 331.6 | 503.5 | 517.5 | 523.1 |
| Lift: the gateway it was made on lets it in | 56 | 6.3 | 11.8 | 30.3 | 40.4 | 60.1 |

- Every block and every lift was followed by every gateway. None took longer than 1 s (2a.13, 2a.23: pass).
- The seven other gateways follow almost together. The difference between the first and the last of them is 5 ms at p50. The time of a block is spread evenly between 6 and 257 ms, which looks like a round that leaves the origin about four times a second. A lift is spread up to about 520 ms.
- No receiving gateway is slower than another: p95 lies between 239 and 252 ms for each of the eight.
- The API call itself takes 2.5 ms for a block and 4.3 ms for a lift at p50.
- 3 s after the last lift no gateway lists a block (2a.40: pass).

This touches `must` of MVP-27 "a block set on one node acts on every reachable gateway within 1 s at p95": seen 251 ms at p95.

### c2b A lift within a second (N1 of MVP-27)

Two rounds of 200 addresses. Each is blocked on one gateway and lifted on another 0.2 to 1.0 s later, with the incident number of the block call. 5 s after the last lift of a round every gateway is asked: the block list, and one request per address and gateway as a visitor (1 600 requests a round).

| Round | Addresses | Listed on any gateway | Refused on any gateway | Lifts first answered 404 | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | 200 | 0 | 0 | 1 (200 after 56 ms) | pass |
| 2 | 200 | 0 | 0 | 1 (200 after 55 ms) | pass |

No block of 400 was left. In 2 of 400 cases the gateway asked for the lift did not know the incident yet and answered 404. The same call 55 ms later answered 200. A script that lifts right after a block on another gateway has to expect that 404.

### c2c Blocks under load

Load: 2 000 requests a second through the balancer from `load-2` on 128 kept connections. Blocks: set on `gw-1` at a fixed rate for 30 s. Two blocks every second are watched on the seven other gateways as in c2a (5 ms polling). After the phase the count of running blocks of every gateway is read four times a second, and 150 blocks of the phase are asked for on all eight gateways as a visitor.

| Phase | Blocks set (all 200) | Made a second | Watched: refused on the others, ms p50 / p95 / max | Over 1 s | Every gateway counts all, s after the last call | Sample of 150 refused on all eight |
| --- | --- | --- | --- | --- | --- | --- |
| 10 a second | 300 | 10.0 | 139 / 147 / 243 | 0 of 420 | 0.30 | yes |
| 50 a second | 1 500 | 50.0 | 139 / 186 / 312 | 0 of 420 | 0.63 | yes |
| 200 a second | 6 000 | 200.0 | 159 / 219 / 769 | 0 of 420 | 0.56 | yes |

| Phase | Load made a second | Failed | p50 ms | p95 ms | p99 ms | max ms | schild cores per gateway |
| --- | --- | --- | --- | --- | --- | --- | --- |
| no blocks | 2 000 | 0 | 2.41 | 3.31 | 4.08 | 19.9 | 0.50 to 1.09 |
| 10 a second | 2 000 | 0 | 2.43 | 3.38 | 4.13 | 17.0 | 0.63 to 1.22 |
| 50 a second | 2 000 | 0 | 2.34 | 3.27 | 3.94 | 11.6 | 0.71 to 1.35 |
| 200 a second | 2 000 | 0 | 2.08 | 3.31 | 5.21 | 30.6 | 1.07 to 1.75 |

- All 7 800 blocks arrived on every gateway. At 200 a second, the cap a node may send (contracts/cluster.md, section 13), nothing queued up: all eight gateways counted all 6 000 blocks 0.56 s after the last call.
- The latest watched block took 769 ms, at 200 a second. p95 stays at 219 ms.
- The latency of the load does not change up to p95. At 200 blocks a second p99 goes from 4.1 to 5.2 ms. No request failed (2c.31: pass).
- 200 blocks a second cost each gateway about 0.6 of a core more than no blocks.
- At the end every gateway counts the same number of blocks: 8 652.

This touches the kill clause "any request waits for a peer or fails because of one": no failed request in 288 000, latency unchanged up to p95.

### c2d `kill -9` while blocks are set

Blocks are set at 20 a second for 30 s, in turn on the seven gateways that stay up. After 8 s the schild process of one gateway gets SIGKILL. systemd starts it again. `load-1` asks `listen.health` every 50 ms. The scenario ran twice, on `gw-5` and on `gw-6`.

| | Run 1 (`gw-5`) | Run 2 (`gw-6`) |
| --- | --- | --- |
| `listen.health` answers again (503) | 5.73 s after the kill | 5.97 s |
| Ready (200) | 7.02 s | 7.21 s |
| At the first 200: refuses every block answered at least 1 s before | 281 of 281 | 285 of 285 |
| 5 s after the last block: refuses all 600 blocks of the scenario | 600 of 600 | 600 of 600 |
| Counts as many blocks as the others | not measured (defect of the scenario, see below) | 9 252 on all eight |

- Of the 7 s, 5 s are the wait of systemd before it restarts (`RestartSec=5s`). From the start of the process the gateway is ready after about 2 s. c4 measured 1.8 to 2.2 s from `systemctl start`.
- The gateway is not ready before it holds the blocks of the group: at its first 200 it refused every block, also those set while it was down.

This touches the kill clause "a lost, empty or returning member deletes or weakens access state on another": the returning member took the state of the others and no other gateway lost a block.

**Failed check 2d.06.** `schild cluster status` on the restarted gateway and on `gw-1` prints "Blocks of the group that run: 0". At the same moment `GET /blocks` of both counts 9 252 running blocks, and the gateways refuse them. The line read 0 at every reading of the run (also with 852 blocks, on `gw-1`, `gw-5` and `gw-6`). The guide says the output names "die Zahl laufender Sperren".

**A defect of my scenario, corrected.** `GET /api/v0/blocks` answers at most 500 items. `limit`, `offset` and `page` in the query change nothing. `total` is right. My first c2d compared the lists and found 500 of 600 on every gateway. The check was wrong, not the gateway. The second run counts by `total` and asks for every address as a visitor. For an operator this means that a list of more than 500 running blocks cannot be read through this call as I used it.

## c3 Throughput

Both load clients run the Go load client at the same time for 20 s per step: kept TLS connections, HTTP/1.1, `GET /self/...`. "Through the balancer": to the public address of the balancer, which writes the PROXY header. "Straight": to the private addresses of the eight gateways, the load client writes the PROXY header and names 200 visitor addresses. CPU and memory are read on every gateway before and after a step. 852 blocks ran during run c3, 9 252 during c3b and c3c.

| Run, check | Path | Connections | Asked a second | Made a second | Failed | p50 ms | p95 ms | p99 ms | max ms | schild cores per gateway (min to max) | Server busy (min to max) | Load client CPU (max) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c3 3.10 | balancer | 256 | 1000 | 1 000 | 0 | 2.64 | 3.42 | 3.99 | 6.71 | 0.37 to 0.84 | 7 % to 23 % | 5 % |
| c3 3.11 | balancer | 256 | 2000 | 2 000 | 0 | 2.47 | 3.41 | 4.65 | 19.76 | 0.48 to 1.04 | 10 % to 30 % | 8 % |
| c3 3.12 | balancer | 256 | 4000 | 4 000 | 0 | 2.3 | 3.27 | 4.42 | 28.56 | 0.66 to 1.38 | 14 % to 34 % | 11 % |
| c3 3.13 | balancer | 256 | 8000 | 7 996 | 0 | 1.68 | 2.94 | 5.68 | 47.64 | 1.11 to 1.79 | 30 % to 47 % | 16 % |
| c3 3.14 | balancer | 256 | 12000 | 11 995 | 0 | 1.31 | 2.46 | 5.98 | 35.26 | 1.41 to 1.80 | 35 % to 45 % | 20 % |
| c3 3.15 | balancer | 256 | 16000 | 15 980 | 0 | 1.37 | 10.71 | 19.26 | 36.44 | 1.76 to 2.07 | 46 % to 54 % | 22 % |
| c3 3.16 | balancer | 256 | 24000 | 22 039 | 0 | 8.99 | 18.19 | 21.33 | 57.16 | 2.22 to 2.60 | 56 % to 65 % | 25 % |
| c3 3.17 | balancer | 256 | 32000 | 30 034 | 0 | 7.83 | 13.3 | 19.99 | 43.46 | 2.88 to 3.28 | 72 % to 82 % | 30 % |
| c3 3.18 | balancer | 256 | no limit | 30 411 | 0 | 7.76 | 13.16 | 20.5 | 44.0 | 2.91 to 3.29 | 73 % to 82 % | 29 % |
| c3 3.30 | balancer | 32 | 4000 | 4 000 | 0 | 1.79 | 2.98 | 3.85 | 16.98 | 0.70 to 1.41 | 17 % to 39 % | 10 % |
| c3 3.31 | balancer | 32 | 4000 | 4 000 | 0 | 2.18 | 3.11 | 4.12 | 11.52 | 0.65 to 1.33 | 14 % to 38 % | 10 % |
| c3 3.32 | balancer | 32 | 4000 | 3 998 | 0 | 2.23 | 3.09 | 3.88 | 11.62 | 0.69 to 1.42 | 12 % to 43 % | 10 % |
| c3 3.40 | straight | 256 | 8000 | 7 999 | 0 | 1.54 | 2.4 | 3.97 | 37.01 | 1.04 to 1.80 | 16 % to 49 % | 15 % |
| c3 3.41 | straight | 256 | 16000 | 15 998 | 0 | 0.99 | 2.36 | 7.22 | 43.42 | 1.70 to 2.08 | 39 % to 54 % | 18 % |
| c3 3.42 | straight | 256 | no limit | 36 363 | 0 | 5.05 | 19.24 | 32.79 | 164.57 | 3.65 to 3.68 | 92 % to 92 % | 27 % |
| c3b 3.10 | balancer | 1024 | no limit | 22 781 | 0 | 45.99 | 52.41 | 58.18 | 80.41 | 2.40 to 3.13 | 60 % to 78 % | 22 % |
| c3b 3.40 | straight | 1024 | no limit | 32 898 | 0 | 27.95 | 65.35 | 93.62 | 196.26 | 3.64 to 3.69 | 91 % to 92 % | 25 % |
| c3c 3.10 | balancer | 2048 | no limit | 20 739 | 0 | 94.98 | 111.24 | 146.57 | 284.61 | 2.38 to 2.96 | 60 % to 74 % | 21 % |
| c3c 3.40 | straight | 2048 | no limit | 32 810 | 0 | 58.75 | 103.8 | 122.93 | 232.84 | 3.64 to 3.71 | 91 % to 93 % | 23 % |

- **No request failed in any step**, and every answer was 200: 6.2 million requests in the 19 steps.
- **Through the balancer, 256 connections:** the latency is flat up to 12 000 requests a second (p95 2.5 ms). At 16 000 p95 is 10.7 ms. The highest rate made is 30 400 a second, with the gateways 73 % to 82 % busy.
- **Straight, 256 connections:** at 16 000 a second p95 is 2.4 ms. The highest rate made is 36 400 a second with every gateway 92 % busy. That is about 4 500 requests a second per gateway with 4 shared vCPUs, for a request the gateway answers itself.
- **More connections do not help through the balancer.** With 1 024 connections it made 22 800 a second (p50 46 ms), with 2 048 connections 20 700 a second (p50 95 ms), and the gateways were 60 % to 78 % busy. Straight to the gateways the same connections made 32 900 and 32 800 a second at 91 % to 93 % busy.
- **Was the balancer the limit?** From about 16 000 requests a second on, yes: the path through the balancer adds latency that the straight path does not have, and it carries 21 000 to 30 000 requests a second while the gateways have room. The limit is not the 10 000 connections of the lb11: at most 2 048 were open. I cannot tell the balancer itself from the public network path to it, because the load clients reach the balancer by its public address.
- **Were the load clients the limit?** Not by CPU: each used at most 30 % of its four cores. In the steps "no limit" the rate is bound by the number of connections and the latency of an answer, so those steps show what the path carries at that number of connections.
- **CPU per gateway does not grow in proportion.** At 1 000 requests a second over the cluster (125 per gateway) a gateway uses 0.4 to 0.8 of a core. Idle it uses 0.05. At 4 500 per gateway it uses 3.7 cores. A gateway of a cluster also takes in the requests the other seven served, so its work follows the load of the whole cluster. This run did not measure a gateway with `cluster.enabled` off for comparison.
- **Memory:** the schild process held 300 to 370 MiB before the load and 380 to 490 MiB after, of 7 752 MiB. No steal time was counted on any gateway.
- `gw-3` used less CPU than the others at the same rate in every step (same CPU model). In the straight steps without a limit it served 15 % of the requests.

## Distribution over the gateways

**What the distribution depends on here.** The balancer runs in TCP mode with round robin. It deals out TCP connections, not requests. The load client keeps its connections open and sends its requests in turn over them. So the spread of the requests follows the spread of the connections. A gateway that gets one connection more than another gets that much more traffic for as long as the connection lives. With few connections one connection is a larger share, so an uneven deal would show there first: with 32 connections, one connection more is 3 % of all requests.

**How it was read.** Requests: each gateway counts the requests it served itself (`counters_24h.requests` of `GET /overview` on its dashboard API), read before and after a step. In every step the sum over the gateways equals the number the load clients sent, to the request. Connections: the established TCP connections on the website port, as the kernel of each gateway lists them in the middle of a step.

**Result.** The balancer dealt the connections exactly evenly in all 14 steps through it: 4, 32, 128 or 256 per gateway, never one more or less. The requests follow: 12.5 % each up to 16 000 requests a second (max/min at most 1.001), and 12.13 % to 13.17 % in the steps at the top, where a gateway that answers faster serves more on its connections. The three steps with 32 connections are as even as the others. The balancer dealt 4 connections to each gateway three times in a row.

The straight steps do not go through the balancer. The load client opens the same number of connections to every gateway there. They are in the table to show the second effect alone: with an even deal of connections and no rate limit, `gw-3` serves 15 % and the slowest gateway 11.5 %.

| Run, check | Path | Connections | Made a second | Requests: min share | max share | max/min | Counted by the gateways | Sent by the clients | Connections per gateway |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c3 3.10 | balancer | 256 | 1 000 | 12.50 % | 12.50 % | 1.000 | 20254 | 20254 | 32 each |
| c3 3.11 | balancer | 256 | 2 000 | 12.50 % | 12.50 % | 1.000 | 40254 | 40254 | 32 each |
| c3 3.12 | balancer | 256 | 4 000 | 12.50 % | 12.50 % | 1.000 | 80246 | 80246 | 32 each |
| c3 3.13 | balancer | 256 | 7 996 | 12.49 % | 12.50 % | 1.001 | 160216 | 160216 | 32 each |
| c3 3.14 | balancer | 256 | 11 995 | 12.50 % | 12.50 % | 1.001 | 240196 | 240196 | 32 each |
| c3 3.15 | balancer | 256 | 15 980 | 12.50 % | 12.50 % | 1.000 | 320007 | 320007 | 32 each |
| c3 3.16 | balancer | 256 | 22 039 | 12.47 % | 12.54 % | 1.006 | 441234 | 441234 | 32 each |
| c3 3.17 | balancer | 256 | 30 034 | 12.25 % | 12.88 % | 1.052 | 601249 | 601249 | 32 each |
| c3 3.18 | balancer | 256 | 30 411 | 12.13 % | 13.17 % | 1.085 | 608777 | 608777 | 32 each |
| c3 3.30 | balancer | 32 | 4 000 | 12.50 % | 12.50 % | 1.000 | 80022 | 80022 | 4 each |
| c3 3.31 | balancer | 32 | 4 000 | 12.50 % | 12.50 % | 1.000 | 80022 | 80022 | 4 each |
| c3 3.32 | balancer | 32 | 3 998 | 12.47 % | 12.51 % | 1.003 | 80000 | 80000 | 4 each |
| c3 3.40 | straight | 256 | 7 999 | 12.50 % | 12.50 % | 1.000 | 160243 | 160243 | 32 each |
| c3 3.41 | straight | 256 | 15 998 | 12.50 % | 12.50 % | 1.000 | 320216 | 320216 | 32 each |
| c3 3.42 | straight | 256 | 36 363 | 11.63 % | 15.04 % | 1.293 | 727891 | 727891 | 32 each |
| c3b 3.10 | balancer | 1024 | 22 781 | 12.41 % | 12.64 % | 1.018 | 456659 | 456659 | 128 each |
| c3b 3.40 | straight | 1024 | 32 898 | 11.55 % | 15.05 % | 1.302 | 660443 | 660443 | 128 each |
| c3c 3.10 | balancer | 2048 | 20 739 | 12.48 % | 12.51 % | 1.002 | 416708 | 416708 | 256 each |
| c3c 3.40 | straight | 2048 | 32 810 | 11.47 % | 14.89 % | 1.299 | 659369 | 659369 | 256 each |

One table per step. "c3" is the main run, "c3b" and "c3c" are the top steps again with 512 and 1 024 connections per load client.

**c3 3.10:** through the balancer, 256 connections, 1 000 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 2532 | 2532 | 2532 | 2532 | 2532 | 2531 | 2532 | 2531 | 2531 | 2532 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.11:** through the balancer, 256 connections, 2 000 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 5032 | 5033 | 5033 | 5032 | 5031 | 5031 | 5031 | 5031 | 5031 | 5033 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.12:** through the balancer, 256 connections, 4 000 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 10031 | 10031 | 10031 | 10031 | 10032 | 10030 | 10030 | 10030 | 10030 | 10032 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.13:** through the balancer, 256 connections, 7 996 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 20008 | 20029 | 20031 | 20030 | 20030 | 20030 | 20030 | 20028 | 20008 | 20031 | 1.001 |
| Share in percent | 12.49 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.49 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.14:** through the balancer, 256 connections, 11 995 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 30028 | 30023 | 30031 | 30029 | 30029 | 30013 | 30013 | 30030 | 30013 | 30031 | 1.001 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.15:** through the balancer, 256 connections, 15 980 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 39997 | 40009 | 40005 | 40003 | 40002 | 40001 | 39990 | 40000 | 39990 | 40009 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.16:** through the balancer, 256 connections, 22 039 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 55115 | 55049 | 55313 | 55330 | 55046 | 55209 | 55012 | 55160 | 55012 | 55330 | 1.006 |
| Share in percent | 12.49 | 12.48 | 12.54 | 12.54 | 12.48 | 12.51 | 12.47 | 12.50 | 12.47 | 12.54 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.17:** through the balancer, 256 connections, 30 034 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 75087 | 75756 | 77456 | 75525 | 75228 | 73640 | 74082 | 74475 | 73640 | 77456 | 1.052 |
| Share in percent | 12.49 | 12.60 | 12.88 | 12.56 | 12.51 | 12.25 | 12.32 | 12.39 | 12.25 | 12.88 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.18:** through the balancer, 256 connections, 30 411 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 73866 | 76135 | 80154 | 77345 | 75777 | 75059 | 76080 | 74361 | 73866 | 80154 | 1.085 |
| Share in percent | 12.13 | 12.51 | 13.17 | 12.70 | 12.45 | 12.33 | 12.50 | 12.21 | 12.13 | 13.17 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.30:** through the balancer, 32 connections, 4 000 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 10001 | 10003 | 10003 | 10003 | 10003 | 10004 | 10001 | 10004 | 10001 | 10004 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 1.000 |

**c3 3.31:** through the balancer, 32 connections, 4 000 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 10003 | 10001 | 10003 | 10003 | 10003 | 10003 | 10003 | 10003 | 10001 | 10003 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 1.000 |

**c3 3.32:** through the balancer, 32 connections, 3 998 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 10003 | 10004 | 10004 | 10002 | 9978 | 10003 | 10003 | 10003 | 9978 | 10004 | 1.003 |
| Share in percent | 12.50 | 12.51 | 12.51 | 12.50 | 12.47 | 12.50 | 12.50 | 12.50 | 12.47 | 12.51 | |
| Open connections | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 4 | 1.000 |

**c3 3.40:** straight to the gateways, 256 connections, 7 999 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 20032 | 20030 | 20032 | 20030 | 20030 | 20030 | 20030 | 20029 | 20029 | 20032 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.41:** straight to the gateways, 256 connections, 15 998 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 40031 | 40030 | 40030 | 40030 | 40025 | 40018 | 40022 | 40030 | 40018 | 40031 | 1.000 |
| Share in percent | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | 12.50 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3 3.42:** straight to the gateways, 256 connections, 36 363 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 86271 | 90088 | 109507 | 92144 | 91817 | 87523 | 85860 | 84681 | 84681 | 109507 | 1.293 |
| Share in percent | 11.85 | 12.38 | 15.04 | 12.66 | 12.61 | 12.02 | 11.80 | 11.63 | 11.63 | 15.04 | |
| Open connections | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 32 | 1.000 |

**c3b 3.10:** through the balancer, 1024 connections, 22 781 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 56824 | 56997 | 57704 | 57062 | 57009 | 56680 | 57200 | 57183 | 56680 | 57704 | 1.018 |
| Share in percent | 12.44 | 12.48 | 12.64 | 12.50 | 12.48 | 12.41 | 12.53 | 12.52 | 12.41 | 12.64 | |
| Open connections | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 1.000 |

**c3b 3.40:** straight to the gateways, 1024 connections, 32 898 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 77710 | 81895 | 99365 | 86656 | 80868 | 76302 | 79314 | 78333 | 76302 | 99365 | 1.302 |
| Share in percent | 11.77 | 12.40 | 15.05 | 13.12 | 12.24 | 11.55 | 12.01 | 11.86 | 11.55 | 15.05 | |
| Open connections | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 128 | 1.000 |

**c3c 3.10:** through the balancer, 2048 connections, 20 739 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 52063 | 52071 | 52137 | 52025 | 52124 | 52134 | 52070 | 52084 | 52025 | 52137 | 1.002 |
| Share in percent | 12.49 | 12.50 | 12.51 | 12.48 | 12.51 | 12.51 | 12.50 | 12.50 | 12.48 | 12.51 | |
| Open connections | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 1.000 |

**c3c 3.40:** straight to the gateways, 2048 connections, 32 810 requests a second made.

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | min | max | max/min |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests | 76917 | 82025 | 98191 | 85576 | 79200 | 75608 | 82578 | 79274 | 75608 | 98191 | 1.299 |
| Share in percent | 11.67 | 12.44 | 14.89 | 12.98 | 12.01 | 11.47 | 12.52 | 12.02 | 11.47 | 14.89 | |
| Open connections | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 256 | 1.000 |

**After a failure (c4).** Before the kill every gateway held 31 to 33 connections and 12.1 % to 12.9 % of the requests. At the kill the connections of the dead gateway fail, the load client opens new ones, and the balancer deals them to the gateways that are up. When the gateway returns, nothing moves a connection back.

One gateway (`gw-3`) killed, down for 25 s, then started. Share of the requests in percent, in windows of 5 s after the start:

| Seconds after the start | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | Open connections per gateway |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2 to 7 | 14.83 | 14.45 | 0.00 | 13.70 | 14.07 | 14.44 | 13.67 | 14.83 | 38, 37, 0, 35, 36, 37, 35, 38 |
| 7 to 12 | 14.83 | 14.44 | 0.10 | 13.66 | 14.05 | 14.43 | 13.66 | 14.83 | 38, 37, 1, 35, 36, 37, 35, 38 |
| 12 to 17 | 14.81 | 14.44 | 0.13 | 13.66 | 14.05 | 14.44 | 13.66 | 14.81 | 38, 37, 0, 35, 36, 37, 35, 38 |
| 32 to 37 | 14.83 | 14.46 | 0.12 | 13.65 | 14.04 | 14.42 | 13.65 | 14.84 | 38, 37, 0, 35, 36, 37, 35, 38 |
| 63 to 68 | 14.84 | 14.44 | 0.13 | 13.66 | 14.06 | 14.42 | 13.63 | 14.82 | 38, 37, 0, 35, 36, 37, 35, 38 |

Three gateways (`gw-2`, `gw-4`, `gw-6`) killed at once, same procedure:

| Seconds after the start | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | Open connections per gateway |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2 to 7 | 19.92 | 0.00 | 19.52 | 0.00 | 20.31 | 0.07 | 20.28 | 19.90 | 51, 0, 50, 0, 52, 0, 52, 51 |
| 7 to 12 | 19.83 | 0.11 | 19.47 | 0.11 | 20.25 | 0.13 | 20.24 | 19.87 | 51, 0, 50, 0, 52, 0, 52, 51 |
| 12 to 17 | 19.86 | 0.12 | 19.46 | 0.12 | 20.20 | 0.12 | 20.26 | 19.85 | 51, 0, 50, 0, 52, 0, 52, 51 |
| 33 to 38 | 19.85 | 0.12 | 19.45 | 0.12 | 20.25 | 0.12 | 20.23 | 19.84 | 51, 0, 50, 0, 52, 0, 52, 51 |
| 58 to 63 | 19.83 | 0.12 | 19.46 | 0.12 | 20.22 | 0.12 | 20.26 | 19.85 | 51, 0, 50, 1, 52, 0, 52, 51 |

All windows are in the raw result `MVP-39-run1/c4.json`.

- **Back in the pool:** the returned gateway serves its first requests 4.5 to 8 s after `systemctl start`, that is 2.5 to 6 s after it is ready. The time comes from the count of its requests in the windows (20 or 22 of the 25 requests of a full window, 14 for `gw-6` in the first window), so it is exact to about a second.
- **Share after the return:** 0.12 %, not 12.5 %, until the end of the measurement 63 to 68 s after the start. The 0.12 % are the new connections of the second client of the scenario, which opens 40 a second: the balancer hands every eighth of them to the returned gateway, as it should. The kept connections of the load stay where they are.
- **How long until one eighth again?** Not within the 68 s measured, and with these clients never: the load client keeps a connection until it fails. The share comes back only as fast as clients open new connections. With visitors whose connections live for seconds to a few minutes it would follow at that pace. This run has no number for that. The five gateways that stayed up carried 20 % each instead of 12.5 % for the whole time.

## c4 Failure under load

Load: 4 000 requests a second through the balancer from both load clients on 256 kept connections, 110 s. A second client opens a new TLS connection through the balancer every 25 ms and sends one request. After 15 s the schild process of the gateways gets SIGKILL. The unit is told not to restart for 25 s, so the gateways stay down and the balancer is what is measured. Then they are started.

| | One gateway (`gw-3`) | Three at once (`gw-2`, `gw-4`, `gw-6`) |
| --- | --- | --- |
| Requests sent by the load | 440 247 | 440 248 |
| Failed requests | 31 | 109 |
| Connections open on the killed gateways before the kill | 31 | 97 |
| Seconds of the load with a failed request | 1 (the second of the kill) | 1 (the second of the kill) |
| New connections opened by the load in that second | 31, none failed | 97 |
| New connections of the second client while the gateways were down | 996, none failed | 995, none failed |
| Latency of the load over the whole run, ms p50 / p95 / p99 / max | 2.26 / 3.27 / 4.48 / 26.5 | 1.81 / 3.07 / 4.23 / 33.3 |
| Ready after `systemctl start` | 1.83 s | 2.05 to 2.20 s |
| First requests from the balancer after `systemctl start` | about 8 s | about 4.5 s (`gw-6`), about 8 s (`gw-2`, `gw-4`) |

- **Failed requests.** With one gateway killed, exactly the 31 requests on its 31 open connections failed. With three killed, 109 failed: 97 for the open connections and 12 more in the same second. I cannot tell whether the 12 were new connections the balancer handed to a gateway that had just died, or connections that reached a second gateway a moment before it was killed (the three kills lie within 30 ms).
- **For how long does the balancer hand connections to a dead gateway?** In this run a client did not see it at all. The second client opened 40 connections a second from the moment of the kill, and none of 996 and 995 failed. The health check of the balancer needs two failed checks 3 s apart to take a target out, so it did not know yet. The balancer must have passed a refused connection on to another target. The guide describes HAProxy without `option redispatch`, which hands connections to a dead server for about three seconds. This balancer behaved better than that. A process that is dead refuses the connection at once. A server that is gone or hangs does not, and this run did not measure that case.
- **No request to a gateway that stayed up failed or waited** (4.10b, 4.20b: pass). Failures lie in the second of the kill only. This touches the kill clause "any request waits for a peer or fails because of one" and the `must` "one node of a fleet killed under load: only requests in flight on it fail". Seen: the failed requests equal the connections open on the killed gateway, plus 12 unexplained in the case of three.
- After both cases `schild cluster status` lists all eight members as `ok`.

Not measured in c4: a reboot of a server, lost blocks under this load (c2d measured them without load through the balancer), events and requests of the killed gateway against what the load client sent, and whether a visitor is asked for the browser check again.

## c7 One rate limit over eight gateways

A rate limit is made on `gw-1`: `GET /self/limit`, 60 per 24 hours, burst 60, mode `block`. It was listed on all eight gateways 0.9 s later. Then 5 clients per rate send 300 requests each. Every request goes on a new connection to the next gateway in turn, as round robin does. This scenario does not use the balancer: behind it there are only two visitor addresses, and a limit in mode `block` on one of them would stand in the way of everything after. The spread is the same, the addresses are the scenario's own.

| Rate of one client | Passed of 300, per client | Limit | Bound of MVP-27 (limit plus one second at that rate) | Result |
| --- | --- | --- | --- | --- |
| 10 a second | 63, 63, 64, 65, 64 | 60 | 70 | pass |
| 50 a second | 83, 83, 84, 85, 85 | 60 | 110 | pass |
| 200 a second | 144, 146, 142, 146, 141 | 60 | 260 | pass |

Every client stayed inside the bound of `must`. The numbers also show what the bound means: a client that sends 200 requests a second over eight gateways gets 141 to 146 requests through a limit of 60. That is about 0.4 s of its rate over the limit. The guide says limits count "mit etwa einer Sekunde Verzug" under round robin. After the limit, the answer is 429.

## Surprises

- The start page of every gateway is `degraded` from the first minute, in a cluster that works (1.06b).
- `schild cluster status` counts 0 running blocks whatever runs (2d.06).
- `GET /blocks` ends at 500 items.
- The balancer hid dead gateways from new connections completely.
- The throughput through the balancer falls when the clients open more connections, while the gateways are not busy.
- A gateway that returns after a failure gets one hundredth of its share with clients that keep their connections. Nothing in the cluster or the balancer moves load back to it. A rolling update of all gateways would push the kept connections to the gateways updated last.
- A block arrives in a quarter of a second, a lift in half a second. Both are faster than the guide says.

## What was not measured, and why

- **Of the scenarios of the spec:** c2 as the spec frames it (a planned stop against the interval of the health check, IPv4 against IPv6, what the health check sends), c5 update under load, c6 network faults, c8 certificates with 2 000 names, c9 a long run, c10. The task of this run named c1, blocks, c3, c4 and c7.
- **Throughput with `cluster.enabled` off** and with the application in the path. The requests ask a path the gateway answers itself.
- **Sixteen gateways, dedicated vCPUs, a larger balancer type.** The account allowed 8 dedicated vCPUs. So the question whether an lb21 or lb31 carries more is open.
- **Blocks that a scenario of schild sets itself.** All blocks came from the dashboard API. No attack traffic was sent (DEVELOPMENT.md, rule 7).
- **Behaviour detection under load.** The gateways were in their observation phase after the installation.
- **A hanging or vanished server** (SIGSTOP, a cut network) behind this balancer. Only a dead process was measured.
- **Repeats.** Every scenario ran once, c2d twice. The numbers are one sample each. The steps are 20 or 30 s long.
- **The balancer's own view.** Its health status and its metrics were not read from the hoster's API during the faults.
- The polling of a watch has a pause of 2 ms (5 ms in c2c). A block time is exact to that.

## What went differently than planned

- The scenarios ran detached on `load-1` (`scenarios/run.sh detach`), because the starting machine had a slow line and was about to go offline.
- The first c2c was stopped by me after its first phase: the load client on `load-2` could not start, because a copy from the starting machine that had broken off still held the file. The file was replaced and c2c ran again in full. The 252 blocks of the stopped run stayed set, which is why the later counts start at 852.
- The first c2d judged the block lists by their length and failed at the cap of 500 items (above). Its other checks stand. The second run is the one in the tables where the two differ.
- I changed the setup in one place, in a commit of its own: the lab website answers `/self/*` itself. Without it every request ends at the Python application on two cores.
- I extended the load client of the lab harness by three flags (`-tls`, `-proxy=false`, `-timeline`), in a commit of its own.

## Cost

The lab stood for 47 minutes: 11 servers (10 with 4 shared vCPUs, 1 with 2) and one load balancer. The hoster bills by the started hour, so the run cost 11 server hours and 1 balancer hour, about 0.61 EUR before tax by the prices `up` read from the API, plus the public IPv4 addresses. `run.sh delete` ended with exit 0. Its last task reports that nothing carries the label of the run any more: 0 servers, 0 load balancers, 0 networks, 0 firewalls, 0 placement groups, 0 SSH keys, 0 addresses, 0 volumes.

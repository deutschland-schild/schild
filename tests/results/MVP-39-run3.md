# MVP-39 run 3: throughput against the number of gateways, 2 to 16

Measured on 2026-12-04 by a measuring agent that built neither the gateway nor the lab setup. The spec is [MVP-39](../specs/MVP-39-cluster-cloud-lab.yaml). Runs 1 and 2 measured one size, eight gateways ([MVP-39-run1.md](MVP-39-run1.md), [MVP-39-run2.md](MVP-39-run2.md)). This run asks one question: how does the throughput of a cluster grow with the number of gateways? A human decides what the numbers mean for the product. This report says what was seen.

- Result file: [MVP-39-run3.json](MVP-39-run3.json). Every check with what it saw: [MVP-39-run3-checks.md](MVP-39-run3-checks.md). Raw results: [MVP-39-run3/](MVP-39-run3).
- Scenario: [c20.py](../testlab/measure/cluster-cloud/scenarios/c20.py), one command per size. Seed 39.
- 80 checks were judged: 79 pass, 1 fail. The other checks are measurements (`number`) or things seen (`info`).
- The load steps sent 61 647 725 requests. None failed, and every answer was 200.
- The raw results name no CPU model. The scenario recorded the name during the run, and I replaced it in the files afterwards. The scenario now records a hash of it.

## The answer

**Throughput grows with every gateway added, but not in proportion.** Two gateways make 10 428 requests a second. Sixteen make 62 694. That is 6.0 times the throughput for 8 times the gateways. One gateway makes 5 214 requests a second in a cluster of two and 3 918 in a cluster of sixteen, 75 % of that.

| Gateways | Load clients | Maximum straight, requests a second (median of three) | Requests a second per gateway | Against 2 gateways, per gateway | p95 at 2 000 a second per gateway, ms | Server busy at the maximum | Idle schild cores per gateway (median) | Block refused by all others, ms p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **2** | 4 | 10 428 | 5 214 | 100 % | 1.94 | 99 % to 99 % | 0.014 | 250 |
| **4** | 4 | 21 062 | 5 266 | 101 % | 1.83 | 99 % to 99 % | 0.017 | 255 |
| **8** | 4 | 37 405 | 4 676 | 90 % | 5.11 | 98 % to 99 % | 0.032 | 240 |
| **13** | 4 | 53 248 | 4 096 | 79 % | 10.40 | 97 % to 98 % | 0.043 (1) | 262 |
| **15** | 2 | 60 804 | 4 054 | 78 % | 8.62 | 97 % to 98 % | 0.054 | 276 |
| **16** | 1 | 62 694 | 3 918 | 75 % | 12.22 | 96 % to 97 % | 0.060 | 386 |
| 16, cluster off | 1 | 80 332 | 5 021 | 96 % | 4.81 | 98 % to 99 % | 0.008 | not measured |

(1) Read again ten minutes after the first reading. The first reading (median 0.255) fell into the time in which five new gateways fetched what the eight old ones held. See "Idle cost".

"Requests a second per gateway" is the maximum divided by the number of gateways. "Server busy" is the share of the four vCPUs of a gateway that were not idle, lowest and highest gateway. The sizes are 2, 4, 8, 13, 15 and 16, and the number of load clients changes from 15 on. The account allowed 18 servers, not the 21 the plan needed. "What went differently than planned" says how the run dealt with that, and two control steps show that the number of load clients did not change the result.

Two things lower the number per gateway. They can be told apart:

1. **The cluster itself, and its cost grows with every member.** With `cluster.enabled: false` the same sixteen servers make 80 332 requests a second, 28 % more than as a cluster (62 694). Every gateway of a cluster receives about 60 bytes from every other gateway for every request that gateway served. So a gateway of a cluster of sixteen receives 1 109 bytes per request served anywhere in the cluster. Without the cluster it receives 206. The CPU time one request costs rises with the size: 0.76 to 0.79 ms without a cluster and at 2 and 4 gateways, 0.82 ms at 8, 0.89 ms at 13, 0.94 ms at 16.
2. **Two of the sixteen servers were half as fast as the others.** `gw-8` and `gw-12` have shared vCPUs that gave 53 % of the speed of the fastest server in a CPU benchmark without schild, at every reading of the run. They served half of what the others served. A cluster of 2 or 4 did not hold one of them. This costs the cluster of sixteen about 6 % of its sum, and it is a property of the rented machines, not of the cluster.

Measured against the speed of the machines, the maximum per gateway falls from about 5 200 to 5 600 requests a second (2 and 4 gateways) to 4 270 (16 gateways). Without the cluster the same sixteen machines make 5 490 by that measure. So at sixteen gateways the cluster takes about 22 % of the throughput a gateway has alone.

The load client and the network were not the limit. The gateways were 96 % to 99 % busy at every maximum. The load clients used at most 52 % of their CPU with the cluster on, and no server counted stolen CPU time.

## What was measured, and on what

| | |
| --- | --- |
| Under test | the released package `schild` 0.1.0-alpha.11 from the apt channel `alpha`, the same binary on every gateway (SHA-256 `56e12759...13d77`). No development build |
| Gateways | 2, then 4, 8, 13, 15 and 16 cloud servers, each 4 shared vCPUs and 8 GB of memory (7 752 MiB), Debian 13, x86-64, the same CPU model, two spread placement groups |
| Load clients | cloud servers of the same type: 4 up to 13 gateways, 2 at 15, 1 at 16 |
| Application | 1 cloud server, 2 shared vCPUs and 4 GB. It is not in the path of the load |
| Balancer | 1 load balancer of the hoster, type lb31 (40 000 connections), TCP mode, round robin, PROXY protocol on port 443, health check every 3 s on `/.schild/readyz` over TLS |
| Network | one private network. The scenario runs on `load-1` inside it |
| Cluster | set up by the lab role as the guide says. The lab grew upward: `up` was called again with the next size, and the role restarted every gateway with the new list of peers |

The lab stood from 17:32 to 19:12 UTC, 100 minutes.

How the scenario measures, the same at every size:

- **The load.** The load clients run the Go load client of the lab harness at the same time. Together they hold 32 kept TLS connections per gateway. They ask `/self/...`, a path the lab website answers itself behind `import schild`. Straight to the gateways the load client writes the PROXY header and names 200 visitor addresses of 198.18.0.0/15. Through the balancer a gateway sees one address per load client.
- **Maximum.** No rate limit, 30 s, three repeats. The table gives each repeat and the median.
- **Fixed load.** 2 000 requests a second per gateway, 30 s, straight and through the balancer.
- **CPU.** CPU seconds of the schild process and the CPU counters of the server (`/proc`), read on every gateway before and after a step.
- **Machine speed.** `openssl speed -multi 4 sha256` for 3 s on every gateway at once, before and after the load steps. It shows what a server gives without schild in the path. The scenario has this check from the second run at 8 gateways on.
- **Network.** The byte counters of the interfaces of every gateway, before and after a step. Valid from the second run at 8 gateways on. Before that my reading missed the private interface.
- **Blocks.** 20 blocks set through the dashboard API, each on another gateway in turn. `load-1` asks every gateway for the address every 2 ms on a kept connection. The time runs from the moment the API call is sent to the first 403, as c2a of run 1 did.
- The gateways were in the 14 days after the installation in which behaviour detection only observes. The load set no block (check 20.46 at every size).

## The most important results

1. **Throughput: 10 428, 21 062, 37 405, 53 248, 60 804 and 62 694 requests a second with 2, 4, 8, 13, 15 and 16 gateways.** From 2 to 4 it doubles. From 4 on every added gateway brings less. Per gateway: 5 214, 5 266, 4 676, 4 096, 4 054, 3 918.
2. **The cluster costs 22 % of the throughput at sixteen gateways and nothing that this run could measure at two and four.** The same sixteen servers make 80 332 requests a second with the cluster off.
3. **The cost is the traffic between the gateways.** Each gateway receives about 60 bytes from each other gateway per request. This number is the same at 8, 13, 15 and 16 gateways. So the traffic between the gateways grows with the square of the size at a fixed load per gateway.
4. **At a fixed load of 2 000 requests a second per gateway, a gateway uses 2.0 cores at 2, 4 and 8 gateways and 2.3 cores at 16.** With the cluster off it uses 1.9. The latency at p50 stays at 1.0 to 1.2 ms at every size.
5. **An idle cluster costs little: 0.014 of a core per gateway at 2 and 0.060 at 16.** The network traffic of an idle gateway grows from 0.15 Mbit a second at 8 to 0.34 at 16.
6. **A block reaches every gateway in about a quarter of a second at every size.** p95 until the last gateway refuses: 250, 255, 240, 262, 276 and 386 ms. No block took longer than 463 ms.
7. **A gateway that joins fetches what the others hold, and that takes minutes.** After the step to 15 and to 16 gateways, the new gateways received up to 57 Mbit a second for 2 to 3 minutes, and gateways used up to 1.5 cores, with no load on the cluster.

One check failed, and it found something else than it looked for:

- **20.54, second run at 8 gateways.** The 20 addresses had been blocked and lifted in the first run 10 minutes before. The API answered every new block with 200, and no gateway refused one of the addresses within 10 s. See "A block of an address that was lifted before".

## Maximum straight to the gateways

| Gateways | Load clients | Repeat 1 | Repeat 2 | Repeat 3 | Median | Per gateway | Failed | p50 ms | p95 ms | p99 ms | Server busy per gateway | Stolen CPU time | Load client CPU (max) | Requests of a gateway: min share | max share |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 4 | 10 428 | 10 512 | 10 349 | 10 428 | 5 214 | 0 | 4.61 | 16.28 | 24.93 | 99 % to 99 % | none | 6 % | 48.17 % | 51.83 % |
| 4 | 4 | 21 062 | 21 086 | 20 564 | 21 062 | 5 266 | 0 | 4.6 | 15.96 | 25.17 | 99 % to 99 % | none | 11 % | 23.26 % | 26.57 % |
| 8 | 4 | 36 869 | 37 405 | 37 671 | 37 405 | 4 676 | 0 | 4.96 | 18.95 | 34.51 | 98 % to 99 % | none | 16 % | 6.49 % | 15.33 % |
| 8, second run | 4 | 36 388 | 36 558 | 36 777 | 36 558 | 4 570 | 0 | 5.11 | 19.77 | 35.85 | 98 % to 98 % | none | 16 % | 6.39 % | 14.96 % |
| 13 | 4 | 53 682 | 53 248 | 52 984 | 53 248 | 4 096 | 0 | 5.57 | 22.5 | 38.55 | 97 % to 98 % | none | 22 % | 4.08 % | 9.67 % |
| 13, control | 2 | 53 106 | 52 735 | 51 551 | 52 735 | 4 056 | 0 | 5.73 | 21.98 | 38.71 | 96 % to 98 % | none | 28 % | 4.10 % | 9.26 % |
| 15 | 2 | 59 892 | 60 804 | 60 905 | 60 804 | 4 054 | 0 | 5.76 | 22.5 | 37.25 | 97 % to 98 % | none | 35 % | 3.46 % | 8.03 % |
| 15, control | 1 | 60 454 | 60 853 | 60 183 | 60 454 | 4 030 | 0 | 5.59 | 22.09 | 38.17 | 97 % to 98 % | none | 51 % | 3.31 % | 8.23 % |
| 16 | 1 | 62 037 | 62 742 | 62 694 | 62 694 | 3 918 | 0 | 5.87 | 22.89 | 38.08 | 96 % to 97 % | none | 52 % | 3.00 % | 7.58 % |
| 16, cluster off | 1 | 79 128 | 80 444 | 80 332 | 80 332 | 5 021 | 0 | 4.67 | 15.7 | 27.94 | 98 % to 99 % | none | 57 % | 3.41 % | 7.74 % |

- **No request failed** in any repeat, and every answer was 200.
- **The repeats agree.** The three repeats of a size differ by 1 % to 3 %.
- **Second run at 8 gateways:** 36 558 against 37 405 in the first, 2 % less. Run 1 of this spec measured 36 363 with eight gateways, on other servers of the same type.
- **The load clients were not the limit by CPU.** With four load clients, each used at most 22 % of its four cores. The one load client at 16 gateways used 52 %, and 57 % with the cluster off.
- **Did fewer load clients change the result?** Two controls say no. At 13 gateways, 2 load clients made 52 735 a second and 4 made 53 248. At 15 gateways, 1 load client made 60 454 and 2 made 60 804. Both differences (1.0 % and 0.6 %) are smaller than the spread of the repeats. With the cluster off, the one load client used 57 % of its CPU at 80 332 requests a second. No control covers that rate, so 80 332 may be too low and the cost of the cluster may be larger than this run says.
- **The share of a gateway is uneven at the maximum.** With an even deal of connections and no rate limit, a faster server serves more. From 8 gateways on, the slowest gateway serves less than half of what the fastest serves.

## Why throughput does not grow in proportion

| Gateways | Sum of the machine speeds (fastest = 1) | Maximum per unit of speed | Fastest gateway, requests a second | Slowest gateway | CPU per request at the maximum, ms (median gateway) | CPU per request at 2 000 a second, ms | Bytes a gateway receives per request served in the cluster | Of these from other gateways, per request and per other gateway |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 1.99 (2) | 5 240 | 5 407 | 5 025 | 0.79 | 1.00 | not read | not read |
| 4 | 3.79 (2) | 5 557 | 5 599 | 4 901 | 0.76 | 1.02 | not read | not read |
| 8 | 7.27 (2) | 5 145 | 5 749 | 2 433 | 0.83 | 1.04 | not read | not read |
| 8, second run | 7.24 | 5 046 | 5 473 | 2 337 | 0.82 | 1.01 | 617 | 59 |
| 13 | 11.37 | 4 683 | 5 154 | 2 177 | 0.89 | 1.13 | 898 | 58 |
| 13, control | 11.66 | 4 523 | 4 889 | 2 163 | 0.87 | 1.10 | 922 | 60 |
| 15 | 13.65 | 4 455 | 4 887 | 2 107 | 0.91 | 1.13 | 1037 | 59 |
| 15, control | 13.73 | 4 403 | 4 989 | 2 006 | 0.90 | 1.13 | 1052 | 60 |
| 16 | 14.70 | 4 266 | 4 756 | 1 881 | 0.94 | 1.17 | 1109 | 60 |
| 16, cluster off | 14.64 | 5 485 | 6 224 | 2 738 | 0.76 | 0.93 | 206 | - |

(2) Not read in these runs. The value is the speed of the same servers as read in the second run at 8 gateways. The speed of a server was the same at every reading (`gw-8` and `gw-12`: 0.53 each time).

**The machines.** All sixteen gateways report the same CPU model and none counted stolen CPU time. Still `gw-8` and `gw-12` gave 3 750 MB a second in the benchmark and the others 6 150 to 7 100. Their vCPUs are shared, and what a shared vCPU gives depends on the host. At the maximum these two served 1 880 to 2 430 requests a second each, and the others 3 320 to 5 750. "Maximum per unit of speed" divides the throughput by the sum of the speeds, with the fastest server as 1. It is a rough measure: the benchmark is not schild, and servers of the same speed differ by 10 % and more in what they serve. It takes the two slow servers out of the comparison, and that is all it is used for here.

**The cluster.** Three readings point the same way:

- **CPU per request.** At the maximum a gateway spends 0.76 to 0.79 ms of CPU per request it serves at 2 and 4 gateways and with the cluster off. It spends 0.82 ms at 8 gateways, 0.89 at 13, 0.91 at 15 and 0.94 at 16. The gateways are fully busy at every size, so more CPU per request is less throughput.
- **Bytes between the gateways.** With the cluster off, a gateway receives 206 bytes per request: the request of the client with its TLS and TCP framing. In a cluster of 8 it receives 617 bytes per request served in the cluster, in a cluster of 16 it receives 1 109. The difference, divided by the number of other gateways, is 58 to 60 bytes at every size. So every gateway hands something to every other gateway for every request, or the same amount in batches. Run 1 said that a gateway of a cluster "also takes in the requests the other seven served". This run has the number for it.
- **Cluster off.** The same servers, the same stores on disk, the same load client, 4 minutes later: 80 332 requests a second instead of 62 694.

At the maximum of sixteen gateways the gateways receive 555 Mbit a second in sum. About 450 of them come from other gateways, 28 Mbit a second per gateway. I did not measure what the private network carries at most. The gateways were 96 % to 97 % busy, so the numbers point to the CPU that this traffic costs and not to the network.

**What I could not tell apart:**

- **The size of the cluster and the age of the stores.** The lab grew upward. The cluster had served 44 million requests before the run at 16. At 13 gateways the store of `gw-6` had reached its size cap (`schild.db` 105 MB, the log line "size cap applied" every 10 to 15 s). The clusters of 2 and 4 ran on fresh stores. The run with the cluster off speaks against a large effect of the stores: it ran last, on the oldest stores, and a gateway spent 0.76 ms per request, the same as at 2 and 4 gateways.
- **What exactly travels.** I measured bytes on the interfaces, not the messages of the mesh port. The 60 bytes per request and peer are the sum of everything the gateways hand each other under load.
- **Machine and cluster below 10 %.** The step from 2 to 4 gateways shows no cost (5 214 and 5 266 per gateway). The servers differ by more than a cost of a few percent would be.
- **One sample per size.** Each size ran once (8 twice), on one set of servers, on one evening.

**Per gateway.** Requests a second of each gateway in the median repeat, its machine speed, and the cores it used at the fixed load:

**2 gateways.**

| | gw-1 | gw-2 |
| --- | --- | --- |
| Requests a second at the maximum | 5 025 | 5 407 |
| schild cores at 2 000 a second | 1.97 | 2.00 |

**4 gateways.**

| | gw-1 | gw-2 | gw-3 | gw-4 |
| --- | --- | --- | --- | --- |
| Requests a second at the maximum | 4 901 | 5 599 | 5 225 | 5 343 |
| schild cores at 2 000 a second | 2.05 | 2.03 | 2.04 | 1.93 |

**8 gateways.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 4 499 | 5 749 | 4 717 | 5 427 | 5 234 | 4 640 | 4 814 | 2 433 |
| schild cores at 2 000 a second | 2.16 | 1.97 | 2.22 | 2.04 | 2.05 | 2.04 | 2.03 | 3.33 |

**8, second run.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 4 143 | 5 473 | 4 860 | 4 974 | 5 459 | 4 563 | 4 767 | 2 337 |
| Machine speed against the fastest | 0.99 | 1.00 | 0.92 | 0.88 | 0.97 | 0.99 | 0.99 | 0.53 |
| schild cores at 2 000 a second | 2.08 | 1.80 | 2.03 | 2.02 | 1.77 | 2.02 | 1.90 | 3.32 |

**13 gateways.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | gw-9 | gw-10 | gw-11 | gw-12 | gw-13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 4 160 | 4 407 | 4 555 | 4 634 | 4 802 | 3 315 | 4 564 | 2 177 | 4 407 | 5 154 | 4 240 | 2 368 | 4 509 |
| Machine speed against the fastest | 0.82 | 0.94 | 0.85 | 0.90 | 0.94 | 0.80 | 0.96 | 0.41 | 1.00 | 0.95 | 0.99 | 0.52 | 0.98 |
| schild cores at 2 000 a second | 2.20 | 2.26 | 2.30 | 2.30 | 2.17 | 3.23 | 2.16 | 3.59 | 2.17 | 2.11 | 2.26 | 3.43 | 2.31 |

**13, control.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | gw-9 | gw-10 | gw-11 | gw-12 | gw-13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 4 059 | 3 929 | 4 532 | 4 763 | 4 889 | 4 489 | 4 519 | 2 163 | 4 438 | 4 832 | 4 162 | 2 184 | 3 858 |
| Machine speed against the fastest | 0.99 | 0.99 | 0.88 | 0.92 | 0.94 | 1.00 | 1.00 | 0.53 | 0.99 | 0.93 | 0.99 | 0.53 | 0.98 |
| schild cores at 2 000 a second | 2.26 | 2.30 | 2.28 | 2.11 | 2.18 | 2.16 | 2.12 | 3.57 | 2.20 | 2.13 | 2.20 | 3.53 | 2.34 |

**15 gateways.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | gw-9 | gw-10 | gw-11 | gw-12 | gw-13 | gw-14 | gw-15 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 3 823 | 4 454 | 4 527 | 4 582 | 4 887 | 4 275 | 4 390 | 2 107 | 4 177 | 4 508 | 3 951 | 2 143 | 4 600 | 4 193 | 4 239 |
| Machine speed against the fastest | 0.96 | 0.99 | 0.92 | 0.90 | 0.97 | 1.00 | 1.00 | 0.53 | 0.99 | 0.93 | 0.95 | 0.53 | 1.00 | 0.99 | 0.99 |
| schild cores at 2 000 a second | 2.58 | 2.20 | 2.24 | 2.32 | 2.06 | 2.26 | 2.21 | 3.62 | 2.38 | 2.28 | 2.34 | 3.49 | 2.12 | 2.27 | 2.26 |

**15, control.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | gw-9 | gw-10 | gw-11 | gw-12 | gw-13 | gw-14 | gw-15 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 3 826 | 4 324 | 4 420 | 4 420 | 4 989 | 4 291 | 4 399 | 2 006 | 4 089 | 4 660 | 4 113 | 2 014 | 4 584 | 4 285 | 4 185 |
| Machine speed against the fastest | 1.00 | 0.98 | 0.90 | 0.89 | 0.96 | 1.00 | 1.00 | 0.53 | 1.00 | 0.93 | 1.00 | 0.53 | 1.00 | 1.00 | 0.99 |
| schild cores at 2 000 a second | 2.28 | 2.31 | 2.27 | 2.44 | 1.92 | 2.21 | 2.13 | 3.66 | 2.25 | 2.19 | 2.23 | 3.53 | 2.28 | 2.15 | 2.22 |

**16 gateways.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | gw-9 | gw-10 | gw-11 | gw-12 | gw-13 | gw-14 | gw-15 | gw-16 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 3 631 | 4 431 | 4 352 | 4 406 | 4 756 | 4 133 | 4 255 | 1 976 | 4 055 | 4 476 | 4 068 | 1 881 | 4 285 | 4 082 | 4 081 | 3 921 |
| Machine speed against the fastest | 0.95 | 1.00 | 0.91 | 0.87 | 0.97 | 1.00 | 1.00 | 0.53 | 1.00 | 0.94 | 0.99 | 0.53 | 0.99 | 0.98 | 0.99 | 0.98 |
| schild cores at 2 000 a second | 2.64 | 2.30 | 2.34 | 2.53 | 2.13 | 2.31 | 2.22 | 3.75 | 2.40 | 2.37 | 2.33 | 3.63 | 2.33 | 2.31 | 2.26 | 2.37 |

**16, cluster off.**

| | gw-1 | gw-2 | gw-3 | gw-4 | gw-5 | gw-6 | gw-7 | gw-8 | gw-9 | gw-10 | gw-11 | gw-12 | gw-13 | gw-14 | gw-15 | gw-16 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Requests a second at the maximum | 5 131 | 5 541 | 5 563 | 5 550 | 6 224 | 5 207 | 5 229 | 2 787 | 4 891 | 5 521 | 4 939 | 2 738 | 5 635 | 5 130 | 5 110 | 5 169 |
| Machine speed against the fastest | 0.96 | 0.99 | 0.91 | 0.91 | 0.98 | 1.00 | 1.00 | 0.54 | 0.99 | 0.93 | 0.99 | 0.53 | 0.99 | 0.99 | 1.00 | 0.99 |
| schild cores at 2 000 a second | 2.13 | 1.86 | 2.07 | 1.84 | 1.54 | 1.87 | 1.84 | 3.07 | 1.85 | 1.89 | 1.85 | 3.08 | 1.75 | 1.86 | 1.83 | 1.92 |

## A fixed load per gateway, straight and through the balancer

"20.20" is the fixed load straight to the gateways, "20.40" the same through the balancer, "20.41" no rate limit through the balancer. The share of a gateway is what it counted itself (`GET /overview`). In every step the gateways counted exactly the requests the load clients sent.

| Gateways | Check | Path | Asked a second | Made a second | Failed | p50 ms | p95 ms | p99 ms | max ms | schild cores per gateway, min to max | median | Server busy, min to max | Load client CPU (max) | Requests of a gateway: min share | max share | max/min | Connections per gateway |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 20.20 | straight | 4 000 | 4 000 | 0 | 1.1 | 1.94 | 4.8 | 15.15 | 1.97 to 2.00 | 2.00 | 49 % to 50 % | 5 % | 50.00 % | 50.00 % | 1.000 | 32 each |
| 2 | 20.40 | balancer | 4 000 | 4 000 | 0 | 1.39 | 2.33 | 5.24 | 27.72 | 1.95 to 2.07 | 2.07 | 49 % to 54 % | 7 % | 50.00 % | 50.00 % | 1.000 | 32 each |
| 2 | 20.41 | balancer | no limit | 10 136 | 0 | 4.83 | 16.72 | 27.82 | 103.8 | 3.97 to 3.97 | 3.97 | 99 % to 99 % | 7 % | 47.47 % | 52.53 % | 1.106 | 32 each |
| 4 | 20.20 | straight | 8 000 | 8 000 | 0 | 1.02 | 1.83 | 4.71 | 24.17 | 1.93 to 2.05 | 2.04 | 39 % to 56 % | 7 % | 25.00 % | 25.00 % | 1.000 | 32 each |
| 4 | 20.40 | balancer | 8 000 | 7 999 | 0 | 1.36 | 2.5 | 6.14 | 24.39 | 1.93 to 2.16 | 2.03 | 44 % to 56 % | 10 % | 25.00 % | 25.00 % | 1.000 | 32 each |
| 4 | 20.41 | balancer | no limit | 21 152 | 0 | 4.46 | 16.42 | 25.61 | 216.76 | 3.96 to 3.96 | 3.96 | 99 % to 99 % | 12 % | 22.76 % | 26.49 % | 1.164 | 31 to 32 |
| 8 | 20.20 | straight | 16 000 | 15 974 | 0 | 1.08 | 5.11 | 16.29 | 208.51 | 1.97 to 3.33 | 2.05 | 42 % to 84 % | 13 % | 12.37 % | 12.52 % | 1.013 | 32 each |
| 8 | 20.40 | balancer | 16 000 | 15 939 | 0 | 1.42 | 5.76 | 17.25 | 212.64 | 1.82 to 3.28 | 2.02 | 41 % to 83 % | 16 % | 12.28 % | 12.54 % | 1.021 | 32 each |
| 8 | 20.41 | balancer | no limit | 36 973 | 0 | 5.14 | 19.4 | 33.14 | 219.01 | 3.91 to 3.93 | 3.93 | 98 % to 99 % | 22 % | 6.46 % | 14.64 % | 2.267 | 32 each |
| 8, second run | 20.20 | straight | 16 000 | 15 795 | 0 | 1.03 | 4.43 | 15.72 | 215.03 | 1.77 to 3.32 | 2.02 | 39 % to 84 % | 12 % | 11.37 % | 12.66 % | 1.113 | 32 each |
| 8, second run | 20.40 | balancer | 16 000 | 15 999 | 0 | 1.36 | 6.88 | 20.77 | 54.79 | 1.86 to 3.41 | 2.03 | 43 % to 86 % | 15 % | 12.50 % | 12.50 % | 1.000 | 32 each |
| 8, second run | 20.41 | balancer | no limit | 36 130 | 0 | 5.25 | 19.95 | 34.3 | 153.63 | 3.91 to 3.94 | 3.93 | 98 % to 99 % | 21 % | 6.47 % | 15.09 % | 2.332 | 32 each |
| 13 | 20.20 | straight | 26 000 | 25 959 | 0 | 1.17 | 10.4 | 25.69 | 68.09 | 2.11 to 3.59 | 2.26 | 52 % to 90 % | 14 % | 7.61 % | 7.70 % | 1.013 | 32 each |
| 13 | 20.40 | balancer | 26 000 | 25 900 | 0 | 1.5 | 10.49 | 24.59 | 85.62 | 2.03 to 3.57 | 2.21 | 48 % to 90 % | 20 % | 7.60 % | 7.70 % | 1.014 | 32 each |
| 13 | 20.41 | balancer | no limit | 52 065 | 0 | 5.92 | 22.45 | 39.11 | 245.76 | 3.84 to 3.90 | 3.88 | 96 % to 98 % | 25 % | 3.94 % | 8.71 % | 2.211 | 32 to 33 |
| 13, control | 20.20 | straight | 26 000 | 25 966 | 0 | 1.05 | 10.55 | 24.58 | 66.54 | 2.11 to 3.57 | 2.20 | 52 % to 89 % | 24 % | 7.65 % | 7.70 % | 1.007 | 32 each |
| 15 | 20.20 | straight | 30 000 | 29 954 | 0 | 1.02 | 8.62 | 21.52 | 64.6 | 2.06 to 3.62 | 2.27 | 49 % to 91 % | 23 % | 6.61 % | 6.67 % | 1.010 | 32 each |
| 15 | 20.40 | balancer | 30 000 | 29 507 | 0 | 1.56 | 8.78 | 21.33 | 414.69 | 1.88 to 3.57 | 2.28 | 40 % to 90 % | 28 % | 6.03 % | 6.72 % | 1.114 | 32 each |
| 15 | 20.41 | balancer | no limit | 60 342 | 0 | 5.79 | 21.72 | 36.38 | 421.37 | 3.86 to 3.92 | 3.90 | 97 % to 98 % | 35 % | 3.37 % | 8.05 % | 2.385 | 32 to 33 |
| 15, control | 20.20 | straight | 30 000 | 29 716 | 0 | 1.1 | 10.37 | 24.26 | 420.11 | 1.92 to 3.66 | 2.25 | 30 % to 92 % | 35 % | 6.26 % | 6.71 % | 1.072 | 32 each |
| 16 | 20.20 | straight | 32 000 | 31 708 | 0 | 1.15 | 12.22 | 27.35 | 218.76 | 2.13 to 3.75 | 2.34 | 51 % to 94 % | 38 % | 5.99 % | 6.27 % | 1.047 | 32 each |
| 16 | 20.40 | balancer | 32 000 | 31 723 | 0 | 1.47 | 11.36 | 24.92 | 221.77 | 2.02 to 3.65 | 2.32 | 54 % to 92 % | 37 % | 6.13 % | 6.27 % | 1.023 | 32 each |
| 16 | 20.41 | balancer | no limit | 61 892 | 0 | 6.12 | 22.32 | 36.98 | 239.21 | 3.84 to 3.88 | 3.87 | 96 % to 97 % | 48 % | 3.07 % | 7.57 % | 2.463 | 32 each |
| 16, cluster off | 20.20 | straight | 32 000 | 31 805 | 0 | 1.09 | 4.81 | 11.2 | 214.87 | 1.54 to 3.08 | 1.86 | 17 % to 78 % | 36 % | 6.22 % | 6.25 % | 1.005 | 32 each |

- **CPU per gateway at 2 000 requests a second:** 2.00 cores (median) at 2 gateways, 2.04 at 4, 2.05 at 8, 2.26 at 13, 2.27 at 15, 2.34 at 16, and 1.86 with the cluster off. The two slow servers used 3.3 to 3.8 cores for the same load.
- **Latency.** p50 stays at 1.0 to 1.2 ms straight at every size. p95 rises from 1.8 to 1.9 ms (2 and 4 gateways) to 4.4 to 5.1 ms at 8 and 8.6 to 12.2 ms from 13 on. The steps with a higher p95 are the steps with a slow server in the cluster: `gw-8` from 8 on, `gw-12` from 13 on. These two were 84 % to 94 % busy at 2 000 requests a second. The load client reports one latency for all gateways, so I cannot give the p95 of the other gateways alone. With the cluster off the two slow servers were 78 % busy and p95 was 4.8 ms.
- **Not every step made its rate.** At 16 gateways the load made 31 708 of 32 000 requests a second, at 13 gateways 25 959 of 26 000. A load client keeps 32 connections per gateway and sends on a connection only when the last answer is there. The slow gateways answered too slowly for their share.
- **Through the balancer** the fixed load costs 0.3 to 0.5 ms more at p50. At 2 and 4 gateways it costs 0.4 to 0.7 ms more at p95. From 8 on, p95 follows the slow servers on both paths. Without a rate limit the path through the lb31 made 97 % to 100 % of the straight maximum at every size (61 892 of 62 694 at 16). Run 1 saw the lb11 add latency above 16 000 requests a second and end at 30 400. The lb31 did not limit this run. It cost 0.07 EUR an hour.
- **The balancer deals evenly at every size.** Every gateway held 32 connections, in a few steps one gateway held 31 or 33. At the fixed load the share of the requests is even to max/min 1.00 to 1.02 in most steps. It reaches 1.05 to 1.11 in four steps from 8 gateways on, straight and through the balancer, where one gateway did not make its share of the rate. Without a rate limit the share follows the speed of the server, as straight.

## Idle cost

60 s without load. The scenario of the sizes 15 and 16 first waits until no gateway uses more than 0.15 of a core over 10 s.

| Gateways | Waited until quiet, s | Idle schild cores per gateway: min | median | max | mean | Network per gateway while idle, Mbit a second in / out | Memory of schild after the load, MiB: min / median / max |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | not waited | 0.010 | 0.014 | 0.014 | 0.012 | not read | 352 / 356 / 356 |
| 4 | not waited | 0.015 | 0.017 | 0.021 | 0.017 | not read | 355 / 366 / 369 |
| 8 | not waited | 0.023 | 0.032 | 0.049 | 0.032 | not read | 366 / 378 / 396 |
| 8, second run | not waited | 0.019 | 0.032 | 0.046 | 0.030 | 0.15 / 0.16 | 384 / 401 / 410 |
| 13 | not waited | 0.036 | 0.255 | 1.300 | 0.356 | 0.32 / 2.57 | 369 / 396 / 422 |
| 15 | 123 | 0.030 | 0.054 | 0.077 | 0.051 | 0.30 / 0.31 | 374 / 394 / 409 |
| 16 | 175 | 0.032 | 0.060 | 0.079 | 0.054 | 0.34 / 0.34 | 388 / 399 / 408 |
| 16, cluster off | 10 | 0.005 | 0.008 | 0.011 | 0.008 | 0.03 / 0.02 | 314 / 323 / 332 |
| 13, read again 10 minutes later | 10 | 0.031 | 0.043 | 0.067 | 0.045 | 0.28 / 0.28 | - |

- **Idle cores per gateway grow with the size:** 0.012 (mean) at 2 gateways, 0.017 at 4, 0.032 at 8, 0.045 at 13, 0.051 at 15, 0.054 at 16. A gateway alone uses 0.008. The cores are those of the schild process, and the kernel counts them in ticks of 10 ms, so the smallest values are exact to about 0.002.
- **Idle traffic:** a gateway of 8 exchanges 0.15 Mbit a second with the others, a gateway of 16 exchanges 0.34. That is about 0.02 Mbit a second per pair.
- **The first idle reading at 13 is not idle.** It ran 1 to 2 minutes after `up` had added five gateways. The old gateways sent up to 12.5 Mbit a second and used up to 1.3 cores. Ten minutes later the same cluster read 0.045 cores. The fixed load and the maximum at 13 started right after the first idle reading, so the gateways may still have fetched then. `gw-6` served 6.2 % of the requests in the three repeats and 8.4 % in the control 5 minutes later, so the maximum at 13 may be 1 % to 2 % too low.
- **After a join.** The scenario waited 123 s at 15 gateways and 175 s at 16 until the cluster was quiet. In that time a new gateway received up to 45 and 57 Mbit a second, and single gateways used 0.7 to 1.5 cores. At 4 and 8 gateways the scenario did not wait, and the idle readings there were low from the start. The cluster had served 1.5 and 4.5 million requests by then, against 29 and 44 million before the steps to 15 and 16. I did not measure what a joining gateway fetches or whether it serves requests more slowly while it does.
- **Memory.** The schild process holds 350 to 450 MiB after the load at every size, of 7 752 MiB. With the cluster off it holds 314 to 332 MiB after a restart and the same load.

## One block at each size

| Gateways | Blocks | Until the last of the other gateways refuses, ms: p50 | p95 | max | Until each other gateway refuses (n): p50 | p95 | max | On the gateway it was set on: p50 | p95 | API call, p50 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 20 | 166 | 250 | 251 | 166 (20) | 250 | 251 | 4.8 | 6.1 | 2.3 |
| 4 | 20 | 186 | 255 | 255 | 185 (60) | 254 | 255 | 4.0 | 5.1 | 2.0 |
| 8 | 20 | 130 | 240 | 316 | 123 (140) | 234 | 316 | 4.8 | 6.5 | 2.9 |
| 13 | 20 | 150 | 262 | 271 | 118 (240) | 254 | 271 | 4.4 | 6.7 | 3.8 |
| 15 | 20 | 192 | 276 | 306 | 138 (280) | 257 | 306 | 5.5 | 6.4 | 4.7 |
| 16 | 20 | 185 | 386 | 463 | 152 (300) | 250 | 463 | 4.9 | 6.8 | 4.1 |

- **Every block was refused by every other gateway**, 1 040 times of 1 040 at the six sizes. None took longer than 1 s (check 20.54).
- **The time does not grow with the size up to 15.** A block is spread between 8 and 316 ms, as in run 1 (123 ms at p50, 251 ms at p95 with eight gateways). At 16 gateways two of the 20 blocks took 386 and 463 ms until the last gateway refused. That is 20 blocks, so the p95 of a size is its second slowest block.
- The gateway a block is set on refuses after 4 to 6 ms.

This touches `must` of MVP-27 "a block set on one node acts on every reachable gateway within 1 s at p95": seen at most 386 ms at p95 with 16 gateways.

## A block of an address that was lifted before

The second run at 8 gateways used the 20 addresses of the first run again. The first run had blocked each of them through the dashboard API and lifted the block through `POST /api/v0/incidents/<n>/unblock` with `false_positive: false`. Ten minutes later the second run blocked them again:

- `POST /api/v0/blocks` answered 200 for all 20, with a new incident number each.
- No gateway refused one of the addresses within 10 s, also not the gateway the block was set on (0 of 160).

I checked this by hand with four fresh addresses on the same cluster. Each was blocked (refused by all eight gateways after 1.5 s), lifted (let in by all eight), and blocked again 2 s or 20 s later, on the same gateway or on another. Every second block answered 200. `GET /blocks` of the gateway it was set on listed it as running, and `GET /incidents/<n>` said `status: blocked`. All eight gateways answered 200 to the address, 1.5 s and 9.5 s later. A gateway other than the one the block was set on did not list it.

`contracts/cluster.md` describes this in the section on blocks ("Which block runs"): a lift leaves an exception of the operator for the client, a block does not run while that exception covers its source, and a block set by hand is "listed while the exception lets the client's requests pass". So the gateways did what the contract says. What I note for a human to judge:

- The answer of the API and the list of blocks give no sign that the block does not act.
- The operator guide says of blocks set in the dashboard that they "wirken auch immer" (`docs/gateway/02-betrieb.md`).
- I did not measure how long this lasts, and not the case of a single gateway.

The scenario now takes addresses that no run before it used on the same lab.

## What went differently than planned

- **The sizes.** The plan was 2, 4, 8 and 16 gateways with 4 load clients. The account takes 18 servers next to the balancer: `up` to 16 failed at the 14th gateway with "Primary IP limit exceeded". The task had named the limit of vCPUs, which was not reached. I measured 13 gateways with 4 load clients, the largest size the plan fits. Then I deleted two load clients through the API of the hoster, measured 15 gateways with 2 load clients, deleted the second load client and measured 16 gateways with 1. Before each step down, a control at the size before showed that fewer load clients make the same throughput (above). `run.sh` has no command that removes one server, so these three deletions did not go through it.
- **Stale host keys.** The hoster gave the new gateways the public addresses of the deleted load clients. `known_hosts` of the run still held the old keys, and `up` could not reach the two new gateways for 5 minutes and failed. I removed the two entries and called `up` again. The same holds for the private addresses in `known_hosts` on `load-1`.
- **`up` on a lab older than an hour fails at the application server.** The role sets the resolver of `app-1` to loopback, where dnsmasq listens on port 5353 and not on 53. So `app-1` resolves no name after its setup. Once the apt cache is older than an hour, the step "Packages" of `up` fails there after 5 tries and 9 minutes. The gateways were set up in the same call. `up` ended with an error and did not write the facts, so `scenarios/run.sh deploy` took the old list of servers until I called `run.sh info`. For the last `up` I wrote a resolver into `resolv.conf` of `app-1` by hand. This is a defect of the lab setup, not of the gateway.
- **`scenarios/run.sh detach`.** The hang of run 2 did not show again: the old line returned after 2 s in two tries, and so did the new one in every call of this run. I changed the line anyway (`ssh -n`, the chain in a subshell, the scenarios copied first), so I cannot say that the cause is found.
- **The scenario changed during the run.** The sizes 2, 4 and 8 (first run) ran with a first version: no machine speed, no wait until the cluster is quiet, and a reading of the network that missed the private interface. I added these after the first run at 8 showed one slow gateway. The load steps and the block step are the same in every version. The second run at 8 exists because of this.
- **Certificates after the start.** A gateway served no TLS in the first minute after the first `up`: the certificate came 61 s after the start. Scenario c1, which I ran once 46 s after the start as a test of `detach`, failed two checks for that reason (`MVP-39-run3/c1-at-the-start.json`, not part of the result file). It also showed the notice `cluster_config_drift` on every gateway, as in run 1. c20 waits until every gateway serves the website.
- **`up` is fast when the line is.** A step of the lab took 2 to 4 minutes, against 12 minutes in run 1.
- After each `up`, `schild cluster status` on every gateway listed exactly the members of the new size, all `ok` (check 20.02 at every size). Going upward gave a clean cluster each time. No fresh lab was needed.

## What was not measured, and why

- **Sixteen gateways with the load side of the smaller sizes.** One load client instead of four, for the reason above. The control at 15 covers it up to 60 000 requests a second.
- **`cluster.enabled: false` at the smaller sizes.** Only at 16. A gateway alone does not know the others, so its number should not depend on the size, but this run did not show that.
- **A cluster of sixteen on fresh stores**, and a cluster of two on old ones. The lab only grew.
- **Dedicated vCPUs.** The account allows 8. With shared vCPUs two of sixteen servers were half as fast as the rest, and nothing but a benchmark showed it.
- **The application in the path.** The requests ask a path the gateway answers itself. A request that goes on to an application costs the gateway other work, and the share of the cluster in it may differ.
- **Requests that need more of the cluster**: rate limits, sign-ins, behaviour detection after the learning period.
- **More connections.** 32 per gateway at every size. Run 1 measured 128 and 256 per gateway at 8 gateways.
- **What a joining gateway fetches**, and the latency of the others while it does.
- **The latency of single gateways.** The load client reports one latency for all targets.
- **Lifts**, blocks under load, failures, updates: runs 1 and 2 measured them at eight gateways. This run set 20 blocks per size and nothing else.
- **Repeats on another day or other servers.**

## Cost

The lab stood for 100 minutes. The hoster bills by the started hour. The servers of the run add up to 35 server hours with 4 shared vCPUs, 2 with 2 shared vCPUs, and 2 balancer hours. That is about 2.19 EUR before tax by the prices `up` read from the API, plus the public IPv4 addresses. At its largest (16 gateways, 1 load client) the lab cost 1.07 EUR an hour.

`run.sh delete` ended with exit 0. Its last task reports that nothing carries the label of the run any more: 0 servers, 0 load balancers, 0 networks, 0 firewalls, 0 placement groups, 0 SSH keys, 0 addresses, 0 volumes. A list of the project by the API afterwards was empty too.

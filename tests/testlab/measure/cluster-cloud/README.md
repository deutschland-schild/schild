# Cluster on cloud servers (MVP-39)

Builds a cluster of Schild Gateways behind a Hetzner load balancer in a Hetzner Cloud project of its own, shows its facts and removes everything again. The spec is [MVP-39](../../../specs/MVP-39-cluster-cloud-lab.yaml). TEST ONLY. It never runs in `make test`, `pnpm check` or a CI workflow.

The lab harness next to it ([../group-lab](../group-lab/README.md)) runs on one host with Linux VMs. This one uses real servers, a real network and the load balancer of a hoster.

## Use

Create a Hetzner Cloud project that holds nothing else, and a read and write API token for it, in the Console. The token is the only input.

```sh
export HCLOUD_TOKEN=<token>          # or leave it out: run.sh asks for it without echo
./run.sh up                          # create what is missing and set up the cluster, then print its facts
./run.sh info                        # print the facts again
./run.sh test                        # smoke checks of the setup
./run.sh delete                      # remove everything of the run and check that nothing is left
./run.sh run [--keep]                # up, test, delete
```

Servers cost by the started hour until `delete`. A stopped server still costs, so there is no step that only stops. `up` prints the cost per hour before it creates anything. If `delete` fails, call it again. Deleting the project in the Console is the last way.

Needs on this machine: `python3`, Go (for the load client and the ACME test server), `ssh`, `curl`. The first call installs Ansible at pinned versions into `.venv` and `.collections` of this directory.

## Size

| Variable | Default | What |
| --- | --- | --- |
| `SCHILD_LAB_GATEWAYS` | 2 | gateways, 2 to 16 |
| `SCHILD_LAB_LOAD_CLIENTS` | 1 | load clients |
| `SCHILD_LAB_GATEWAY_TYPE`, `SCHILD_LAB_LOAD_TYPE`, `SCHILD_LAB_APP_TYPE` | `cpx32`, `cpx32`, `cpx22` | server types; `ccx23` has 4 dedicated vCPUs |
| `SCHILD_LAB_BALANCER_TYPE` | `lb11` | lb11 carries 10 000 connections |
| `SCHILD_LAB_LOCATION` | `nbg1` | location |
| `SCHILD_LAB_VERSION` | `0.1.0-alpha.11` | version of the package `schild` from the channel `alpha`. It has to be newer than 0.1.0-alpha.17, because the role writes the settings of the modules into Caddy's JSON. Until there is such a release, `up` needs `SCHILD_LAB_DEV_BINARY` and refuses to start without it |
| `SCHILD_LAB_DEV_BINARY` | none | path of a linux binary on this machine that replaces the one of the package on every gateway. TEST ONLY, for a recheck of a change; `info` says so |
| `SCHILD_LAB_HEALTH_443` | `site` | where the health check of port 443 asks: `site` is `/.schild/readyz` on the website port over TLS, `health` is `listen.health` |
| `SCHILD_LAB_SSH_FROM` | the public IPv4 address of this machine | networks SSH is let in from, comma separated |
| `SCHILD_LAB_RUN` | `lab` | name of the run; the label of every resource is `schild-lab=<run>` |

The other defaults are in [vars.yml](vars.yml). The limits of a project (vCPUs, addresses, balancers) stand in the Console only. When a limit is too low, `up` fails at the server it could not create and names the limit. Raise it in the Console and call `up` again.

## What stands after `up`

| Server | What runs there |
| --- | --- |
| `gw-1` ... | one gateway each: the package `schild` from the apt repository, set up as [docs/gateway/03-cluster.md](../../../../docs/gateway/03-cluster.md) says for a deployment with one set of files. `schild adapt` makes `/etc/schild/caddy.json` of `schild.yaml`, the role adds the settings of the modules `cluster` and `dashboard`, and a drop-in starts the service with it. Only `cluster.listen` and `listen.health` differ |
| `app-1` | the application behind the gateways (`app.py` of the lab harness) and the ACME test server pebble, which checks a name over the balancer |
| `load-1` ... | the load client `loadgen` of the lab harness. The name of the test website resolves to the balancer there |

- One private network. The mesh port, the health port, the application and pebble listen on private addresses.
- A cloud firewall lets SSH in from the starting machine and nothing else. The gateways are reached over the balancer only.
- The load balancer runs in TCP mode. Port 80 goes on without the PROXY protocol, port 443 with it. TLS ends on the gateways.
- The dashboard listens on loopback. `info` prints the SSH tunnel, the login and an agent token.

The facts lie in `out/<run>/cluster.md` and `cluster.json` (mode 0600, ignored by git), next to the SSH key of the run, the cluster secret and the dashboard password. `delete` removes the directory.

## Files

| File | What |
| --- | --- |
| `run.sh` | the commands; takes the token, installs Ansible, builds `loadgen` and pebble for the servers |
| `vars.yml` | every default |
| `playbooks/up.yml` | checks the project, prints the cost, creates key, network, firewall, placement groups, servers and balancer, then sets up the servers |
| `playbooks/info.yml`, `templates/cluster.md.j2` | the facts |
| `playbooks/smoke.yml` | every gateway a healthy target, `schild cluster status`, the website through the balancer with the client address passed on |
| `playbooks/delete.yml` | removes by label and asks the API what is left |
| `playbooks/tasks/hosts.yml` | reads the servers of the run from the API; no inventory file names a server |
| `roles/schild_cluster` | a cluster from one set of files, as the guide says. It names no hoster and takes any inventory |
| `roles/lab_base`, `roles/lab_app`, `roles/lab_load` | host name and time, the application and pebble, the load client |

## Seen at the builds of 2026-12-04 (two gateways)

- With the PROXY protocol on for a service, the health check of this balancer sends a PROXY header too: `PROXY TCP4 <balancer> <target> <port> <port>`, version 1, before `GET /readyz` (captured with `tcpdump` on a gateway). `listen.health` of 0.1.0-alpha.11 answers it with 400 and the target is unhealthy. So the default check of port 443 asks `/.schild/readyz` over TLS with the name of the website, as the guide says. The check of port 80 (no PROXY protocol) asks `listen.health`.
- With a development build of the fix (branch `fix/health-listener-proxy-header`, D112) and `SCHILD_LAB_HEALTH_443=health`, both services report both gateways as healthy and the smoke checks pass. Once a release holds the fix, `health` can become the default.
- A health check may use another port and another protocol than its service.
- The balancer and the servers take their private addresses from the same subnet. The servers get the low ones, so the balancer has a fixed one at the high end.
- `up` ran from an empty project to a ready cluster in one call, and a second call changed nothing. `delete` left nothing, counted by the API.

## Measurement scenarios

Written by a measuring agent, not by the builder of this setup or of the gateway. They lie in [scenarios](scenarios) and run on `load-1`, inside the private network, so no timing crosses the line of the starting machine. Python 3 standard library and the load client of the lab harness.

```sh
./run.sh up                                # the lab; set SCHILD_LAB_GATEWAYS and SCHILD_LAB_LOAD_CLIENTS first
scenarios/run.sh deploy                    # scenarios, load client and the facts they need, to the load clients
scenarios/run.sh c1                        # one scenario; its checks come back to out/<run>/results/
scenarios/run.sh all                       # deploy, then every scenario in turn
scenarios/run.sh detach c2a c2b c3         # the named scenarios in turn on load-1; the starting machine may go offline
                                           # (arguments after colons: c20:16:off runs `c20.py 16 off`)
scenarios/run.sh fetch                     # bring the checks and logs of load-1 back
scenarios/run.sh collect ../../../results run1   # one result file (contracts/results.schema.json) and a table of every check
```

| Scenario | What |
| --- | --- |
| `c1` | setup: every gateway ready, names, `schild cluster status`, one login for all, notices on the start page |
| `c2a` | a block set on one gateway, a lift made on another: milliseconds until every gateway follows |
| `c2b` | a block lifted on another gateway 0.2 to 1.0 s after it was set (case N1 of MVP-27): is one left? |
| `c2c` | blocks at 10, 50 and 200 a second on one gateway under load through the balancer |
| `c2d` | `kill -9` of one gateway while blocks are set; what it holds when it is ready again |
| `c3` | throughput in steps through the balancer and straight to the gateways; how the balancer spreads requests and connections |
| `c4` | `kill -9` of one gateway and of three at once under load; the share of a gateway after it is back |
| `c7` | one rate limit over eight gateways, requests dealt out in turn |

How a scenario reaches the lab:

- As a visitor: a TLS connection to the website port of a gateway with a PROXY header that names the visitor address. The addresses come from 198.18.0.0/15, the range for benchmarks. Through the balancer a gateway sees the address of the load client.
- As the operator: the dashboard API on loopback of every gateway, through an SSH port forward from `load-1`. For this `load-1` gets the SSH key of the run. The key is made for the run and removed with it.
- As root: commands over SSH (signals, systemd, readings of `/proc`). Nothing listens on a port that the setup did not open.

Every scenario uses the seed 39 and writes its checks to `/opt/mvp39/results/<scenario>.json` on `load-1`. A check is `pass`, `fail`, `number` (a measurement) or `info` (seen, not judged). The scenarios send no attack traffic: blocks are set through the dashboard API, and the load asks `/self/...`, a path the lab website answers itself.

## Blocks that a scenario sets itself (second measurement)

The scenarios above set blocks through the dashboard API. These measure blocks that schild sets by itself, across the cluster.

```sh
scenarios/run.sh deploy
scenarios/run.sh c11                       # control: thresholds crossed in the learning period, nobody is blocked
scenarios/run.sh learning end              # ends the learning period of every gateway, see below
scenarios/run.sh detach c12 c14 c13        # the three scenarios with real blocks, in turn on load-1
scenarios/run.sh c15                       # start it while blocks of c12 still run: their end, then the repeat
scenarios/run.sh c16                       # kill -9 of one gateway while blocks of scenarios run
scenarios/run.sh c17                       # one client through the balancer
scenarios/run.sh fetch
```

| Scenario | What |
| --- | --- |
| `c11` | control in the learning period: clients cross a threshold spread over the gateways; no block, every gateway reports "would have blocked" |
| `learning` | `status` shows `learning_until` of every gateway, `end` ends the learning period |
| `c12` | "Passwort-Raten": 5 failed sign-ins in 1 minute. Spread over the gateways at three paces, to one gateway, and one under the threshold |
| `c13` | "Ausprobieren von Zugangsdaten": 10 different user names in 10 minutes, one sign-in every 20 s |
| `c14` | "Suche nach Schwachstellen": 20 different pages with 404 in 1 minute |
| `c15` | blocks of `c12` end by themselves after 15 minutes; the same clients cross the threshold again and get 1 hour |
| `c16` | `kill -9` of one gateway while blocks of scenarios run |
| `c17` | `load-2` sends failed sign-ins through the balancer and is blocked under its own address; the block is lifted at the end |

`c12`, `c13` and `c14` take `quick` as an argument: two clients per group, as a check of the scenario itself. Their shared code is `scenarios/scn.py`.

**The traffic.** A test client is an address of 198.18.0.0/15 in a PROXY header. It sends sign-ins to `/login`, which the lab application answers with 401, or asks for pages under `/missing/`, which it answers with 404. Each request goes on a new connection straight to a gateway: to the next gateway in turn ("spread", as the round robin of a balancer deals out connections) or always to the same one ("one"). No attack payload, no scanner path, no tool of `tests/adversaries`. So "Wiederholte Angriffsversuche" (two WAF rules) is not measured. Only `c17` goes through the balancer, from `load-2`: nothing else may use `load-2` while its address is blocked.

**How a block is timed.** While a client sends, `load-1` asks every gateway for the client's address on kept connections, every 2 ms for 2.5 s after each request. This polling crosses the threshold of "Aggressives Abrufen", which only observes from the factory. Its hits in the dashboard come from the measurement.

**The learning period.** A scenario blocks only 14 days after the first start of a gateway. `behaviour.distributed.learning_days` takes no value under 14, and the released binary has no command, profile or setting that ends the period earlier. `scenarios/run.sh learning end` therefore does what no operator would do: it stops schild on every gateway, sets the stored first start back by 15 days and starts schild again. The first start is the value of the key `installed_at_v1` in the table `kv` of `/var/lib/schild/schild.db`, a time as RFC 3339 text, kept per gateway and never shared. The clocks of the servers stay as they are: the cluster takes a gateway with a wrong clock out of traffic. The same value names the event store of a gateway towards the cluster (`contracts/cluster.md`), so do this on a fresh lab only.

## Throughput against the size of the cluster (third measurement)

`c20` runs the same measurement on a cluster of N gateways: machine speed, idle cost, 2 000 requests a second per gateway, the maximum straight to the gateways (three repeats), both through the balancer, and 20 blocks. The lab grows upward, because `up` adds servers and removes none.

```sh
SCHILD_LAB_GATEWAYS=2 SCHILD_LAB_LOAD_CLIENTS=4 SCHILD_LAB_BALANCER_TYPE=lb31 ./run.sh up
scenarios/run.sh deploy
scenarios/run.sh c20 2                     # results/c20-n2.json
SCHILD_LAB_GATEWAYS=4 SCHILD_LAB_LOAD_CLIENTS=4 SCHILD_LAB_BALANCER_TYPE=lb31 ./run.sh up
scenarios/run.sh deploy                    # after every `up`: the scenarios read the list of servers from it
scenarios/run.sh c20 4                     # and so on: 8, 16
scenarios/run.sh detach c20:16 cluster:off c20:16:off   # at the end: the same servers with the module cluster off
scenarios/run.sh fetch
```

| Scenario | What |
| --- | --- |
| `c20 <N>` | the measurement at N gateways. Flags: `loads=<K>` only the first K load clients send, `straight` only the steps straight to the gateways, `idle` only the idle reading, `off` for a lab with the cluster off |
| `cluster off`, `cluster on` | writes `enabled` of the module `cluster` in `/etc/schild/caddy.json` on every gateway and restarts schild. TEST ONLY |

Seen at the measurement of 2026-12-04 ([MVP-39-run3.md](../../../results/MVP-39-run3.md)):

- **The account takes 18 servers next to the balancer.** The limit is the number of primary addresses, not the vCPUs. `up` fails at the server it cannot create and names the limit. Sixteen gateways then leave room for one load client. One load client carried 60 000 requests a second at half of its CPU.
- **Servers with shared vCPUs differ.** Two of sixteen gateways were half as fast as the others, with the same CPU model and no stolen time counted. `c20` reads the speed of every gateway (`openssl speed`) before and after the load.
- **A gateway that joins fetches what the others hold.** After `up` added gateways to a cluster that had served 29 and 44 million requests, the cluster needed 2 and 3 minutes to get quiet. `c20` waits for that.
- **`up` on a lab older than an hour fails at `app-1`.** Its resolver points at loopback, where dnsmasq listens on port 5353 only, so apt resolves no name once its cache is old. The gateways are set up in the same call, but `up` ends with an error and does not write the facts. `./run.sh info` writes them. Not fixed here.
- **A server deleted by hand leaves its host key behind.** The hoster gives its address to the next server, and `up` cannot reach that one until the entry is gone from `out/<run>/known_hosts` (and from `/opt/mvp39/known_hosts` on `load-1`).
- **`deploy` after every `up`.** The scenarios read the gateways and load clients from a file that `deploy` writes.
- **A block of an address that was blocked and lifted before does not act**, though the API answers 200. `c20` takes fresh addresses in every run on the same lab.

Not written yet: `c2` of the spec (drain against the interval of the health check, IPv6), `c5`, `c6`, `c8`, `c9`, `c10`.

## Seen at the first measurement (2026-12-04, eight gateways)

- `up` with eight gateways and two load clients ran in one call. It took 12 minutes, most of it the copy of two binaries from the starting machine.
- The lab website now answers `/self/*` itself. Without that every request ends at the Python application of the lab, and a throughput step measures that application.
- `listen.health` holds the private address of each gateway, so `schild.yaml` differs from gateway to gateway in one more key than the cluster's comparison of configurations leaves out. Every gateway then shows the notice `cluster_config_drift`. The report of the run names this.
- A copy of a binary straight from the starting machine to every load client is slow on a slow line. `scenarios/run.sh deploy` uploads once, packed, and `load-1` hands the load client on.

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
| `SCHILD_LAB_VERSION` | `0.1.0-alpha.11` | version of the package `schild` from the channel `alpha` |
| `SCHILD_LAB_DEV_BINARY` | none | path of a linux binary on this machine that replaces the one of the package on every gateway. TEST ONLY, for a recheck of a change; `info` says so |
| `SCHILD_LAB_HEALTH_443` | `site` | where the health check of port 443 asks: `site` is `/.schild/readyz` on the website port over TLS, `health` is `listen.health` |
| `SCHILD_LAB_SSH_FROM` | the public IPv4 address of this machine | networks SSH is let in from, comma separated |
| `SCHILD_LAB_RUN` | `lab` | name of the run; the label of every resource is `schild-lab=<run>` |

The other defaults are in [vars.yml](vars.yml). The limits of a project (vCPUs, addresses, balancers) stand in the Console only. When a limit is too low, `up` fails at the server it could not create and names the limit. Raise it in the Console and call `up` again.

## What stands after `up`

| Server | What runs there |
| --- | --- |
| `gw-1` ... | one gateway each: the package `schild` from the apt repository, set up as [docs/gateway/03-cluster.md](../../../../docs/gateway/03-cluster.md) says for a deployment with one set of files. Only `cluster.listen` and `listen.health` differ |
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

## Not built yet

The measurement scenarios of MVP-39 (`c1` to `c10`). A measuring agent writes them, not the builder of this setup. `run.sh test` runs the smoke checks only.

# Load tests with k6

```sh
tests/testlab/measure/load/run.py                    # all three, about two minutes
tests/testlab/measure/load/run.py overhead --rate 1000
```

Needs Docker, Go and Python 3. It builds a development schild for Linux and starts it, a Caddy without schild, an application and k6 as containers in a network without a way out. Exit code 1 when a check fails. Everything is removed afterwards.

| Scenario | Question | Fails when |
| --- | --- | --- |
| `overhead` | What does schild add to the answer time of a normal visitor? Caddy and schild get the same traffic in turns | more than 5 ms at p95 (`--max-added-ms`), or a visitor does not get the page |
| `attack` | Do visitors still get their page during a flood of forms with 900 fields? The flood breaks no rule, it only costs time | fewer than 99 % get it, or they wait more than 1 s at p95 (`--max-attack-ms`) |
| `reload` | Does `schild reload` with a changed Caddyfile lose requests? Half of the visitors come on new connections | one request fails, or one of the reloads does not come into force |

Before each scenario `run.py` checks that schild blocks an attack and Caddy does not. `run.py --help` lists the settings.

## Reading the numbers

- schild, Caddy and the application have 2 processors and 1 GiB each, k6 has 4. On fewer than 10 processors they take time from each other.
- Run it on a quiet machine, and compare only runs of one machine. The difference between the two lines of `overhead` says more than either of them.
- The visitors send pages, searches, a contact form and a call with JSON, from 60,000 addresses. A site with large forms or uploads has other numbers.
- In `attack` most of the flood gets a 503. schild inspects few expensive requests at once and turns the others away. A real visitor who sends a form that large during the flood can be turned away too.

The load on a cluster behind a balancer is measured by [group-lab](../group-lab/README.md), with a client that speaks the PROXY protocol.

| File | What |
| --- | --- |
| `run.py` | containers, scenarios, checks |
| `k6/` | the traffic; `visitors.js` is the normal visitor |
| `compose.yaml`, `*.Caddyfile` | the setup |

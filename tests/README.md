# Tests

System-level tests of Deutschland-Schild. Unit tests stay next to the code they test (`*_test.go` in the Go modules, Vitest and Playwright in `dashboard/`).

| Path | Content |
| --- | --- |
| [`testlab/`](testlab/README.md) | Test lab: compose stacks t0/t1, evaluator, label stripper, traffic generators |
| `adversaries/` | Red team: malicious lab, Sybil clients, poisoned bundles, SecLang fuzzer |
| `results/` | Local measurement runs (`results/runs/`, gitignored) |

Engineering specs live in [`specs/`](../specs/README.md) (features, ADRs, RFCs, roadmap) and executable contracts in [`contracts/`](../contracts/README.md). Builders never write the measurement they are judged by ([DEVELOPMENT.md](../DEVELOPMENT.md#rules-for-agents), rule 2). Commands: `mise run test`, `mise run //tests/testlab:up t0|t1`, `mise run //tests/testlab:smoke` (see [DEVELOPMENT.md](../DEVELOPMENT.md)).

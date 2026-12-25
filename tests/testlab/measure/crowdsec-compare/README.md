# CrowdSec Hub rules: schild against the CrowdSec engine

```sh
tests/testlab/measure/crowdsec-compare/run.sh
```

Do the rules of the CrowdSec Hub match in schild what they match in CrowdSec? schild translates them ([contracts/crowdsec-hub.md](../../../../contracts/crowdsec-hub.md)), so this sends the same requests to a real CrowdSec engine and to schild and compares the rules each of them reports. Run it after a change of the translation, of the WAF engine (Coraza) or of the rule snapshot (`mise run //gateway:snapshot:crowdsec`).

It takes about 15 seconds. It needs Go, Docker and Python 3 with PyYAML (`mise run //contract:python` puts it into `.venv`). Exit code 1: a difference that nothing explains, a request without an answer, or an engine that reported too few rules.

## How it works

| File | What |
| --- | --- |
| `run.sh` | builds a development schild and starts the comparison |
| `compare.py` | the engine in a container, schild with its Caddyfile, the comparison and what explains a difference (`difference`) |
| `cases.py` | makes about 1,250 requests from the rules: a hit for every way a rule can match, the same in other body formats, and near misses |

- **Same rules on both sides.** The engine gets the files of the hub at the commit of the snapshot in schild. The index is downloaded once and checked against the SHA-256 in the snapshot. `--index FILE` names a copy, for a run without network.
- **Nothing is blocked in schild.** The repositories `crowdsec` and `crs` are in the state `detect`, the events name the rules.
- **Local only.** Both listen on 127.0.0.1. The engine has no account and no name server.
- `--out FILE` writes every request with both answers.

## Differences that are explained

- schild does not load a rule. The reasons are in `gateway/internal/feature/waf_crowdsec/snapshot.NOTICE`.
- A rule on `RAW_BODY` does not see XML and multipart bodies in schild (section 3 of the contract).
- schild also reads `application/vnd.api+json` and `APPLICATION/JSON` as JSON, the engine does not.
- The engine stops at the first rule that matches, schild names all of them. That counts as the same answer.

The last lines name the rules that no request reached in the engine. A few are there in every run: `cases.py` does not make a request for them, or another rule matches first.

The image of the engine is pinned in `compare.py` (`IMAGE`).

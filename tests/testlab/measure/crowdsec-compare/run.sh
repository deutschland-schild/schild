#!/bin/sh
# Builds a development schild and compares its hub rules with the CrowdSec engine, see README.md.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
(cd "$repo/gateway" && go build -o "$bin/schild" ./cmd/schild)
python=python3
python3 -c 'import yaml' 2>/dev/null || python=$repo/.venv/bin/python
PYTHONDONTWRITEBYTECODE=1 "$python" "$here/compare.py" --bin "$bin/schild" "$@"

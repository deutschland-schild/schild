#!/usr/bin/env bash
# Smoke test of a schild-lab image with the shipped quickstart (lab/deploy/quickstart):
# generates a real Ed25519 signing key via `schild-lab keygen`, checks D24 preflight,
# starts it locked down as compose.yaml says, waits for the health check and verifies
# the embedded dashboard on the host's loopback. Used by .github/workflows/release-lab.yml
# before anything is pushed; run locally the same way:
#
#   lab/deploy/release/smoke.sh schild-lab:local
#   EXPECT_VERSION=0.1.0-alpha.1 lab/deploy/release/smoke.sh schild-lab:local
#
# Port 8789 on the host must be free. Everything it starts is removed.
set -euo pipefail

image=${1:?usage: smoke.sh IMAGE}
here=$(cd "$(dirname "$0")" && pwd)
quickstart=$here/../quickstart
project=schild-lab-smoke-$$
base=${SMOKE_TMPDIR:-${TMPDIR:-/tmp}}
mkdir -p "$base"
work=$(mktemp -d "${base%/}/schild-lab-smoke.XXXXXX")
compose=(docker compose -p "$project" --project-directory "$work" -f "$work/compose.yaml")

cleanup() {
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

cp "$quickstart/compose.yaml" "$quickstart/lab.yaml" "$work/"
chmod 0644 "$work/lab.yaml"
mkdir -p "$work/keys"

version=$(docker run --rm "$image" version)
echo "smoke: $version"
if [ -n "${EXPECT_VERSION:-}" ]; then
  if ! grep -qE "^schild-lab ${EXPECT_VERSION//./\\.} contracts [^ ]+ release true$" <<<"$version"; then
    echo "smoke: expected release version $EXPECT_VERSION, got \"$version\"" >&2
    exit 1
  fi
fi

# Generate a fresh real signing key outside the repo as uid 65532 so the
# container can read it with mode 0600 without needing host sudo.
chmod 0777 "$work/keys"
docker run --rm --user 65532:65532 -v "$work/keys:/out" "$image" \
  keygen -out /out/lab.key -lab lab-internal -operator op-internal \
  -keyid lab-internal/main -config-path /etc/schild-lab/keys/lab.key >/dev/null
chmod 0755 "$work/keys"

# Verify config + D24 preflight pass cleanly with the release image.
docker run --rm \
  -v "$work/lab.yaml:/etc/schild-lab/lab.yaml:ro" \
  -v "$work/keys:/etc/schild-lab/keys:ro" \
  "$image" check-config >/dev/null
docker run --rm \
  -v "$work/lab.yaml:/etc/schild-lab/lab.yaml:ro" \
  -v "$work/keys:/etc/schild-lab/keys:ro" \
  "$image" preflight >/dev/null

if [ -n "${SMOKE_NETWORK_MODE:-}" ]; then
  printf 'services:\n  schild-lab:\n    network_mode: %s\n' "$SMOKE_NETWORK_MODE" > "$work/override.yaml"
  compose+=(-f "$work/override.yaml")
fi

SCHILD_LAB_IMAGE=$image "${compose[@]}" up -d
id=$("${compose[@]}" ps -q schild-lab)
status=starting
for _ in $(seq 1 60); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$id")
  if [ "$status" = healthy ]; then break; fi
  sleep 2
done
if [ "$status" != healthy ]; then
  echo "smoke: container is $status" >&2
  "${compose[@]}" logs >&2
  exit 1
fi

# The dashboard answers on the host's loopback and is the built application,
# not the placeholder page.
page=$(curl -fsS --max-time 10 http://127.0.0.1:8789/)
if ! grep -q '<div id="app"' <<<"$page" || ! grep -q '/assets/' <<<"$page"; then
  echo "smoke: http://127.0.0.1:8789/ is not the built lab dashboard" >&2
  head -c 600 <<<"$page" >&2
  exit 1
fi

session=$(curl -fsS --max-time 10 http://127.0.0.1:8789/api/v0/auth/session)
if ! grep -q '"first_run":true' <<<"$session"; then
  echo "smoke: unexpected /api/v0/auth/session response: $session" >&2
  exit 1
fi

# The dashboard port is published on loopback only.
bind=$(docker port "$id" 8789/tcp)
if [ "$bind" != "127.0.0.1:8789" ]; then
  echo "smoke: dashboard published on \"$bind\", expected 127.0.0.1:8789 only" >&2
  exit 1
fi

# Locked down as documented.
hardening=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.Config.User}}' "$id")
if [ "$hardening" != "true [ALL] [no-new-privileges:true] 65532:65532" ]; then
  echo "smoke: unexpected hardening: $hardening" >&2
  exit 1
fi

echo "smoke: OK (healthy, embedded lab dashboard on 127.0.0.1:8789, preflight passed)"

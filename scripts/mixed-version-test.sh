#!/bin/sh
# Runs the mixed-version tests of the gateway: one gateway of a pair on an
# earlier release, as a process of its own, and one on this checkout.
#
#   scripts/mixed-version-test.sh [tag]      default: v0.1.0-alpha.15
#
# It builds the tests of the earlier release from the tag, in a temporary
# directory, together with gateway/internal/feature/cluster/test/testdata/mixed, and hands
# the binary to TestMixedVersion* in SCHILD_OLD_APP_TEST. Nothing in the
# checkout changes. Set CGO_ENABLED=0 where cgo does not link. In a release up to
# 0.1.0-alpha.15 internal/core was internal/app.
set -eu

tag="${1:-v0.1.0-alpha.15}"
root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

git -C "$root" archive "$tag" | tar -x -C "$tmp"
cp "$root"/gateway/internal/feature/cluster/test/testdata/mixed/*_test.go "$tmp/gateway/internal/app/"
(cd "$tmp/gateway" && go test -c ./internal/app -o "$tmp/old.test")

cd "$root/gateway"
SCHILD_OLD_APP_TEST="$tmp/old.test" go test ./internal/feature/cluster/test -run '^TestMixedVersion' -count=1 -v

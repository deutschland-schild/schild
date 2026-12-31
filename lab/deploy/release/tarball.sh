#!/usr/bin/env bash
# Builds the release tarball schild-lab_<version>_linux_<arch>.tar.gz from the
# `dist` target of lab/Dockerfile: the same binary as in the image, built for
# the platform of the builder. Used by the release-lab workflow; locally:
#
#   lab/deploy/release/tarball.sh 0.1.0-alpha.1 arm64 /tmp/out
set -euo pipefail

version=${1:?usage: tarball.sh VERSION ARCH OUTDIR [docker build args]}
arch=${2:?usage: tarball.sh VERSION ARCH OUTDIR [docker build args]}
out=${3:?usage: tarball.sh VERSION ARCH OUTDIR [docker build args]}
shift 3
root=$(cd "$(dirname "$0")/../../.." && pwd)
name=schild-lab_${version}_linux_${arch}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

docker buildx build -f "$root/lab/Dockerfile" --target dist \
  --platform "linux/$arch" \
  --build-arg TAGS=release --build-arg "VERSION=$version" "$@" \
  --provenance=false --sbom=false \
  --output "type=local,dest=$stage" "$root"

want=(LICENSE README.txt lab.yaml schild-lab schild-lab.service)
got=$(find "$stage" -mindepth 1 -maxdepth 1 -exec basename {} \; | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')
if [ "$got" != "${want[*]}" ]; then
  echo "tarball: unexpected content: $got (want: ${want[*]})" >&2
  exit 1
fi
chmod 0755 "$stage/schild-lab"
chmod 0644 "$stage"/LICENSE "$stage"/README.txt "$stage"/lab.yaml "$stage"/schild-lab.service

mkdir -p "$out"
out=$(cd "$out" && pwd)
# Reproducible archive with GNU tar (the release runners); plain tar elsewhere.
if [[ $(tar --version 2>/dev/null) == *'GNU tar'* ]]; then
  tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" -cf - "${want[@]}" | gzip -n -9 > "$out/$name.tar.gz"
else
  # COPYFILE_DISABLE keeps macOS tar from adding ._* files.
  COPYFILE_DISABLE=1 tar -C "$stage" -czf "$out/$name.tar.gz" "${want[@]}"
fi
ls -l "$out/$name.tar.gz"

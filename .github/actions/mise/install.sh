#!/usr/bin/env bash
# Install mise in a fixed version, check its checksum, install the tools of mise.toml and put them on
# the PATH of the following steps. Runs in GitHub Actions, called by action.yml.
#
# A new version: change it here, in min_version of mise.toml and in .devcontainer/devcontainer.json. The
# checksums are in SHASUMS256.txt of the release.
set -euo pipefail

version=2026.12.6
case "$(uname -m)" in
  x86_64) arch=x64 sha=78c52668fc94bc7e4b82a902f9a192f80296edd7a04990c4ff4da47d174ccdef ;;
  aarch64) arch=arm64 sha=1ce80ad2b79f13e322c33ae25ecb221b1951fc25c85d5c52a19d05d5d6772395 ;;
  *) echo "no mise for $(uname -m)" >&2; exit 1 ;;
esac

# action.yml caches this folder. The checksum is checked in both cases.
bin="$HOME/.local/share/mise-bin"
mkdir -p "$bin"
if [[ ! -f "$bin/mise" ]]; then
  curl -fsSL --retry 3 -o "$bin/mise" "https://github.com/jdx/mise/releases/download/v$version/mise-v$version-linux-$arch"
fi
echo "$sha  $bin/mise" | sha256sum --check --quiet
chmod +x "$bin/mise"

export MISE_TRUSTED_CONFIG_PATHS="$GITHUB_WORKSPACE" MISE_YES=1
cd "$GITHUB_WORKSPACE"
"$bin/mise" install
paths="$("$bin/mise" bin-paths)"

printf '%s\n' "$bin" "$paths" >> "$GITHUB_PATH"
printf '%s\n' "MISE_TRUSTED_CONFIG_PATHS=$GITHUB_WORKSPACE" "MISE_YES=1" >> "$GITHUB_ENV"

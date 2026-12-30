#!/usr/bin/env bash
# Netlify "ignore" command (netlify.toml): exit code 0 skips the build, any other code builds.
#
# The website is built only when something it is made of changed since the last deployed commit:
# site/, docs/ (rendered under /doku), the gateway package index, specs, API documents and netlify.toml.
# Go source changes can add packages or change the import graph in the developer header.
#
# When in doubt it builds: no earlier deploy, an unknown commit (shallow clone) or a git error.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 1
from="${CACHED_COMMIT_REF:-}"
to="${COMMIT_REF:-HEAD}"
if [ -z "$from" ] || [ "$from" = "$to" ] || ! git cat-file -e "$from^{commit}" 2>/dev/null; then
  echo "netlify-ignore: no earlier deployed commit to compare with, building"
  exit 1
fi
if git diff --quiet "$from" "$to" -- site docs specs 'gateway/core/*.go' 'gateway/feature/*.go' 'gateway/internal/*.go' 'contracts/*.md' contract/agentapi/openapi.json contract/integration/openapi.json netlify.toml; then
  echo "netlify-ignore: nothing of the website changed between $from and $to, skipping the build"
  exit 0
fi
echo "netlify-ignore: the website changed, building"
exit 1

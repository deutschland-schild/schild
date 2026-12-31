#!/usr/bin/env bash
# Netlify "ignore" command (netlify.toml): exit code 0 skips the build, any other code builds.
#
# Production builds only when the website changed: site/, docs/ (/doku), specs/ (/developers),
# the gateway package index, contracts/*.md (/developers/contracts), the agent API documents (/api), or netlify.toml.
# Deploy Previews also build when dashboard/ or contracts/api/ changed so PRs with UX prototypes
# get live clickable previews at /preview/ and /preview/lab/.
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
paths=(site docs specs 'gateway/core/*.go' 'gateway/feature/*.go' 'gateway/internal/*.go' 'contracts/*.md' contract/agentapi/openapi.json contract/integration/openapi.json netlify.toml)
if [ "${CONTEXT:-}" = "deploy-preview" ] || [ "${CONTEXT:-}" = "branch-deploy" ]; then
  paths+=(dashboard contracts/api)
fi

if git diff --quiet "$from" "$to" -- "${paths[@]}"; then
  echo "netlify-ignore: nothing of the website changed between $from and $to (context=${CONTEXT:-unknown}), skipping the build"
  exit 0
fi
echo "netlify-ignore: relevant files changed (context=${CONTEXT:-unknown}), building"
exit 1

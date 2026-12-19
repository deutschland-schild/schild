#!/usr/bin/env bash
# Netlify Deploy Preview build script (netlify.toml [context.deploy-preview]).
# Runs from base directory `site/`:
#   1. Generates the static Nuxt site (including /specs) with the UX Preview nav link enabled.
#   2. Builds `@schild/client-dashboard` in MSW mock mode (`dist-mock/`) and mounts it at `/preview/`.
# Never runs on production (`main`), which executes `npm run generate` directly.
set -euo pipefail

export NUXT_PUBLIC_DASHBOARD_PREVIEW=1
npm run generate

if ! command -v pnpm >/dev/null 2>&1; then
  corepack enable
fi

(
  cd ../dashboard
  pnpm install --frozen-lockfile
  pnpm --filter @schild/client-dashboard build:mock
)

rm -rf .output/public/preview
cp -R ../dashboard/apps/client-dashboard/dist-mock .output/public/preview
echo "netlify-deploy-preview: mounted client-dashboard mock build at /preview/"

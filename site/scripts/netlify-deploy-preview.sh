#!/usr/bin/env bash
# Netlify Deploy Preview build script (netlify.toml [context.deploy-preview]).
# Runs from base directory `site/`:
#   1. Generates the static Nuxt site (including /developers) with UX Preview nav links enabled.
#   2. Builds `@schild/client-dashboard` in MSW mock mode (`dist-mock/`) and mounts it at `/preview/`.
#   3. Builds `@schild/lab-dashboard` UX prototype (`dist-prototype/`) and mounts it at `/preview/lab/`.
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
  pnpm --filter @schild/lab-dashboard build:prototype
)

rm -rf .output/public/preview
cp -R ../dashboard/apps/client-dashboard/dist-mock .output/public/preview
cp -R ../dashboard/apps/lab-dashboard/dist-prototype .output/public/preview/lab
echo "netlify-deploy-preview: mounted client-dashboard mock at /preview/ and lab-dashboard UX prototype at /preview/lab/"

<script setup lang="ts">
import { sourceUrl } from '~/utils/release'

definePageMeta({ layout: 'developers' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Developers – Deutschland-Schild',
})
useSeoMeta({
  description: 'Schild Developers Hub: architecture, CTO evaluation, living feature specs, executable contracts, ADRs, RFCs, roadmap, and OpenAPI docs.',
  ogLocale: 'en_US',
})

const searchOpen = useState('dev-search-open', () => false)

const { data } = await useAsyncData('developers-overview', async () => {
  const [features, contracts, adrs, rfcs] = await Promise.all([
    queryCollection('features').select('status').all(),
    queryCollection('contracts').select('slug').all(),
    queryCollection('adr').select('code').all(),
    queryCollection('rfcs').select('code').all(),
  ])
  return { features, contracts, adrs, rfcs }
})

const liveCount = computed(() => (data.value?.features ?? []).filter(f => f.status === 'live').length)
const partialCount = computed(() => (data.value?.features ?? []).filter(f => f.status === 'partial').length)
</script>

<template>
  <div class="max-w-4xl py-8 lg:py-12">
    <p class="kicker">Developers · English Engineering Hub</p>
    <h1 class="mt-2 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Build on &amp; evaluate Schild</h1>
    <p class="mt-4 max-w-[66ch] leading-relaxed text-slate">
      One English source of truth rendered directly from Git — for developers, AI coding agents, and CTOs evaluating Schild.
      German operator documentation lives under <NuxtLink to="/doku" class="font-semibold text-link hover:underline">/doku</NuxtLink>.
    </p>

    <div class="mt-6 flex flex-wrap items-center gap-3">
      <button
        type="button"
        class="flex min-w-[15rem] items-center justify-between gap-4 rounded-xl border border-line bg-paper px-4 py-2.5 text-sm text-slate transition hover:border-ink hover:text-ink"
        @click="searchOpen = true"
      >
        <span class="flex items-center gap-2">
          <svg class="size-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
          <span>Search specs, contracts, ADRs …</span>
        </span>
        <kbd class="rounded border border-line bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate">⌘K</kbd>
      </button>
      <NuxtLink to="/api" class="btn-primary !px-4 !py-2.5 !text-sm">Interactive APIs →</NuxtLink>
      <NuxtLink to="/developers/roadmap" class="btn-ghost !px-4 !py-2.5 !text-sm">Roadmap</NuxtLink>
    </div>

    <DeveloperMap />

    <!-- 3 clear starting paths -->
    <section class="mt-10 grid gap-4 md:grid-cols-3" aria-label="Start here">
      <div class="flex flex-col rounded-xl border border-line bg-paper p-5">
        <p class="font-mono text-xs font-semibold text-slate uppercase">For CTOs &amp; Architects</p>
        <h2 class="mt-1.5 text-base font-bold tracking-tight text-ink">Posture &amp; guarantees</h2>
        <ul class="mt-3 space-y-1.5 text-xs leading-relaxed text-slate">
          <li><strong>Alpha</strong> gateway ({{ liveCount }} live, {{ partialCount }} partial features); Lab/Relay not compiled into releases.</li>
          <li><strong>Single static binary</strong> (<code class="code">CGO_ENABLED=0</code>), <code class="code">~0.4 ms</code> hot path (<NuxtLink to="/developers/adr/0002-no-sync-storage-in-hot-path" class="text-link hover:underline">ADR-0002</NuxtLink>), fail-closed WAF (<NuxtLink to="/developers/adr/0003-bounded-waf-and-fail-closed" class="text-link hover:underline">ADR-0003</NuxtLink>).</li>
          <li><strong>100% self-hosted</strong>, zero telemetry, no third-party CAPTCHA (<NuxtLink to="/developers/adr/0017-stateless-browser-check-without-third-parties" class="text-link hover:underline">ADR-0017</NuxtLink>) — no DPA/AVV needed.</li>
          <li><strong>MIT</strong>, cosign + SLSA + SBOM CI releases (<NuxtLink to="/developers/adr/0012-release-build-hardening" class="text-link hover:underline">ADR-0012</NuxtLink>).</li>
        </ul>
        <div class="mt-auto flex flex-wrap gap-x-3 gap-y-1 pt-4 text-xs font-semibold">
          <a :href="sourceUrl('SECURITY.md')" target="_blank" rel="noopener" class="text-link hover:underline">SECURITY.md ↗</a>
          <a :href="sourceUrl('GOVERNANCE.md')" target="_blank" rel="noopener" class="text-link hover:underline">GOVERNANCE.md ↗</a>
          <a :href="sourceUrl('LICENSE')" target="_blank" rel="noopener" class="text-link hover:underline">MIT ↗</a>
        </div>
      </div>

      <div class="flex flex-col rounded-xl border border-line bg-paper p-5">
        <p class="font-mono text-xs font-semibold text-slate uppercase">For Developers</p>
        <h2 class="mt-1.5 text-base font-bold tracking-tight text-ink">First PR in 5 minutes</h2>
        <ul class="mt-3 space-y-1.5 text-xs leading-relaxed text-slate">
          <li>Go 1.27+ (<code class="code">gateway/</code>, <code class="code">contract/</code>) &amp; Vue 3 (<code class="code">dashboard/</code>).</li>
          <li>No Docker needed for unit tests: <code class="code">cd gateway &amp;&amp; go test ./internal/...</code>.</li>
          <li>2,520+ Go ↔ Python contract vectors checked by <code class="code">make contracts-test</code>.</li>
          <li>Spec lint via <code class="code">python3 scripts/check-specs.py</code>.</li>
        </ul>
        <div class="mt-auto flex flex-wrap gap-x-3 gap-y-1 pt-4 text-xs font-semibold">
          <a :href="sourceUrl('DEVELOPMENT.md')" target="_blank" rel="noopener" class="text-link hover:underline">DEVELOPMENT.md ↗</a>
          <a :href="sourceUrl('CONTRIBUTING.md')" target="_blank" rel="noopener" class="text-link hover:underline">CONTRIBUTING.md ↗</a>
        </div>
      </div>

      <div class="flex flex-col rounded-xl border border-line bg-paper p-5">
        <p class="font-mono text-xs font-semibold text-slate uppercase">Integrators &amp; Hosters</p>
        <h2 class="mt-1.5 text-base font-bold tracking-tight text-ink">OpenAPI 3.1 references</h2>
        <ul class="mt-3 space-y-1.5 text-xs leading-relaxed text-slate">
          <li><strong>Gateway Agent API</strong> — loopback automation, rules, blocks, and coding agents (<code class="code">:8789</code>).</li>
          <li><strong>Portal Integration API</strong> — single-website customer sessions for hoster/agency portals (<code class="code">:8790</code>).</li>
          <li><strong>Client Dashboard API</strong> — internal browser UI spec (<code class="code">contracts/api/</code>).</li>
        </ul>
        <div class="mt-auto flex flex-wrap gap-x-3 gap-y-1 pt-4 text-xs font-semibold">
          <NuxtLink to="/api" class="text-link hover:underline">Agent API →</NuxtLink>
          <NuxtLink to="/api?spec=integration" class="text-link hover:underline">Portal API →</NuxtLink>
        </div>
      </div>
    </section>

    <!-- 3-horizon documentation map -->
    <section class="mt-10 border-t border-line pt-8" aria-labelledby="map-heading">
      <h2 id="map-heading" class="text-lg font-bold tracking-tight text-ink">How the engineering docs fit together</h2>
      <div class="mt-4 grid gap-4 sm:grid-cols-3">
        <div class="flex flex-col rounded-xl border border-line bg-white p-5">
          <p class="font-mono text-xs font-semibold text-slate uppercase">1 · Today (Reference)</p>
          <p class="mt-1.5 text-sm font-bold text-ink">What is built on <code class="code">main</code></p>
          <p class="mt-1.5 text-xs leading-relaxed text-slate">
            Living Feature Specs for every shipped capability, plus machine-verified Contracts &amp; schemas.
          </p>
          <div class="mt-auto flex flex-wrap gap-3 pt-4 text-xs font-semibold">
            <NuxtLink to="/developers/features" class="text-link hover:underline">Features ({{ data?.features.length ?? 0 }}) →</NuxtLink>
            <NuxtLink to="/developers/contracts" class="text-link hover:underline">Contracts ({{ data?.contracts.length ?? 0 }}) →</NuxtLink>
          </div>
        </div>

        <div class="flex flex-col rounded-xl border border-line bg-white p-5">
          <p class="font-mono text-xs font-semibold text-slate uppercase">2 · Why (Constraints)</p>
          <p class="mt-1.5 text-sm font-bold text-ink">Rules that stay fixed</p>
          <p class="mt-1.5 text-xs leading-relaxed text-slate">
            Component-scoped Architecture Decision Records locking hot-path, security, storage, and release invariants.
          </p>
          <div class="mt-auto pt-4 text-xs font-semibold">
            <NuxtLink to="/developers/adr" class="text-link hover:underline">Browse ADRs ({{ data?.adrs.length ?? 0 }}) →</NuxtLink>
          </div>
        </div>

        <div class="flex flex-col rounded-xl border border-line bg-white p-5">
          <p class="font-mono text-xs font-semibold text-slate uppercase">3 · Next (Changes)</p>
          <p class="mt-1.5 text-sm font-bold text-ink">Where Schild is heading</p>
          <p class="mt-1.5 text-xs leading-relaxed text-slate">
            One target-state Roadmap plus spec-first RFCs agreed before larger features are coded.
          </p>
          <div class="mt-auto flex flex-wrap gap-3 pt-4 text-xs font-semibold">
            <NuxtLink to="/developers/roadmap" class="text-link hover:underline">Roadmap →</NuxtLink>
            <NuxtLink to="/developers/rfcs" class="text-link hover:underline">RFCs ({{ data?.rfcs.length ?? 0 }}) →</NuxtLink>
          </div>
        </div>
      </div>
    </section>

    <!-- Compact 3-tier change workflow -->
    <section class="mt-10 border-t border-line pt-8" aria-labelledby="workflow-heading">
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="workflow-heading" class="text-lg font-bold tracking-tight text-ink">How changes ship</h2>
        <a :href="sourceUrl('specs/README.md')" target="_blank" rel="noopener" class="text-xs font-semibold text-link hover:underline">Full workflow (specs/README.md) ↗</a>
      </div>
      <div class="mt-4 grid gap-3 sm:grid-cols-3">
        <div class="rounded-lg border border-line bg-paper p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 1 · Direct PR</p>
          <p class="mt-1 text-sm font-semibold text-ink">Bug fixes &amp; refactors</p>
          <p class="mt-1 text-xs leading-relaxed text-slate">No RFC needed. Add a failing-before-fix test and update the Feature Spec if behavior changed.</p>
        </div>
        <div class="rounded-lg border border-line bg-paper p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 2 · RFC first</p>
          <p class="mt-1 text-sm font-semibold text-ink">Features, APIs &amp; UI flows</p>
          <p class="mt-1 text-xs leading-relaxed text-slate">Agree on an RFC (<code class="code">draft → accepted</code>), implement with <code class="code">AC-*</code> tests, then fold into the Feature Spec.</p>
        </div>
        <div class="rounded-lg border border-line bg-paper p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 3 · RFC + ADR</p>
          <p class="mt-1 text-sm font-semibold text-ink">Security, crypto &amp; hot path</p>
          <p class="mt-1 text-xs leading-relaxed text-slate">Adds a new or superseding ADR, threat model notes, and an independent peer or adversarial review.</p>
        </div>
      </div>
    </section>
  </div>
</template>

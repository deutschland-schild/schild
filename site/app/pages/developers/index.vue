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

const { data } = await useAsyncData('developers-overview', async () => {
  const [features, contracts, adrs, rfcs] = await Promise.all([
    queryCollection('features').select('status').all(),
    queryCollection('contracts').select('slug').all(),
    queryCollection('adr').select('code').all(),
    queryCollection('rfcs').select('code').all(),
  ])
  return { features, contracts, adrs, rfcs }
})

const viewer = useTemplateRef('viewer')
const liveCount = computed(() => (data.value?.features ?? []).filter(f => f.status === 'live').length)
const partialCount = computed(() => (data.value?.features ?? []).filter(f => f.status === 'partial').length)
</script>

<template>
  <DeveloperMap ref="viewer" />
  <div class="dev-shell py-12 lg:py-16">
    <p class="kicker">Developer resources</p>
    <h2 id="work-with-schild" class="h2 mt-3 scroll-mt-24">Work with Schild</h2>
    <p class="mt-4 max-w-2xl text-lg leading-relaxed text-slate">
      For setup and operation, see the <NuxtLink to="/doku" class="font-semibold text-link hover:underline">German handbook</NuxtLink>.
    </p>

    <!-- 3 clear starting paths -->
    <section class="mt-10 grid gap-4 md:grid-cols-3" aria-label="Start here">
      <div class="flex min-w-0 flex-col rounded-xl border border-line bg-white p-5 [overflow-wrap:anywhere]">
        <p class="font-mono text-xs font-semibold text-slate uppercase">For CTOs &amp; Architects</p>
        <h2 class="mt-1.5 text-base font-bold tracking-tight text-ink">Gateway status</h2>
        <p class="mt-3 text-sm leading-relaxed text-slate">
          The self-hosted gateway is in alpha. The dashboard ships with it. Fleet management is planned.
        </p>
        <NuxtLink to="/developers/features" class="mt-3 text-sm font-semibold text-link hover:underline">{{ liveCount }} live features · {{ partialCount }} partial →</NuxtLink>
        <div class="mt-auto flex flex-wrap gap-x-3 gap-y-2 pt-5 text-xs font-semibold">
          <a :href="sourceUrl('SECURITY.md')" target="_blank" rel="noopener" class="text-link hover:underline">SECURITY.md ↗</a>
          <a :href="sourceUrl('GOVERNANCE.md')" target="_blank" rel="noopener" class="text-link hover:underline">GOVERNANCE.md ↗</a>
          <a :href="sourceUrl('LICENSE')" target="_blank" rel="noopener" class="text-link hover:underline">MIT ↗</a>
        </div>
      </div>

      <div class="flex min-w-0 flex-col rounded-xl border border-line bg-white p-5 [overflow-wrap:anywhere]">
        <p class="font-mono text-xs font-semibold text-slate uppercase">For Developers</p>
        <h2 class="mt-1.5 text-base font-bold tracking-tight text-ink">Trace a blocked attack</h2>
        <p class="mt-3 text-sm leading-relaxed text-slate">Follow an SQL injection attempt through the gateway. Schild stops the request, blocks the client and tells the cluster peers.</p>
        <button class="mt-3 cursor-pointer text-left text-sm font-semibold text-signal-deep hover:underline" @click="viewer?.exploreAttack()">Open in viewer ↑</button>
        <details class="mt-3 text-sm text-slate">
          <summary class="cursor-pointer font-semibold">Run the scenario test</summary>
          <p class="my-2">From the repository root with Go 1.27.5, look for PASS.</p>
          <pre class="whitespace-pre-wrap rounded-lg bg-mist p-3 font-mono text-xs text-ink [overflow-wrap:anywhere]"><code>(cd gateway &amp;&amp; CGO_ENABLED=0 go test ./internal/feature/behaviour/impl/behaviour_engine -run '^TestWAFRepeat$' -count=1 -v)</code></pre>
        </details>
        <div class="mt-auto flex flex-wrap gap-x-3 gap-y-2 pt-5 text-xs font-semibold">
          <NuxtLink to="/developers/features/waf-and-rules" class="text-link hover:underline">WAF spec →</NuxtLink>
          <NuxtLink to="/developers/features/behaviour-and-rate-limits" class="text-link hover:underline">Scenario spec →</NuxtLink>
          <a :href="sourceUrl('gateway/internal/feature/behaviour/impl/behaviour_engine/scenarios.go')" class="text-link hover:underline">Code ↗</a>
          <a :href="sourceUrl('gateway/internal/feature/behaviour/impl/behaviour_engine/engine_test.go')" class="text-link hover:underline">Tests ↗</a>
        </div>
      </div>

      <div class="flex min-w-0 flex-col rounded-xl border border-line bg-white p-5 [overflow-wrap:anywhere]">
        <p class="font-mono text-xs font-semibold text-slate uppercase">Integrators &amp; Hosters</p>
        <h2 class="mt-1.5 text-base font-bold tracking-tight text-ink">OpenAPI 3.1 references</h2>
        <p class="mt-3 text-sm leading-relaxed text-slate">Use the Agent API to automate gateway tasks or the Portal API to give customers access to one website.</p>
        <div class="mt-auto flex flex-wrap gap-x-3 gap-y-2 pt-5 text-xs font-semibold">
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
          <p class="font-mono text-xs font-semibold text-slate uppercase">Today (Reference)</p>
          <p class="mt-1.5 text-sm font-bold text-ink">What is built on <code class="code">main</code></p>
          <p class="mt-1.5 text-sm leading-relaxed text-slate">
            Living Feature Specs for every shipped capability, plus machine-verified Contracts &amp; schemas.
          </p>
          <div class="mt-auto flex flex-wrap gap-3 pt-4 text-xs font-semibold">
            <NuxtLink to="/developers/features" class="text-link hover:underline">Features ({{ data?.features.length ?? 0 }}) →</NuxtLink>
            <NuxtLink to="/developers/contracts" class="text-link hover:underline">Contracts ({{ data?.contracts.length ?? 0 }}) →</NuxtLink>
          </div>
        </div>

        <div class="flex flex-col rounded-xl border border-line bg-white p-5">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Why (Constraints)</p>
          <p class="mt-1.5 text-sm font-bold text-ink">Rules that stay fixed</p>
          <p class="mt-1.5 text-sm leading-relaxed text-slate">
            Component-scoped Architecture Decision Records locking hot-path, security, storage, and release invariants.
          </p>
          <div class="mt-auto pt-4 text-xs font-semibold">
            <NuxtLink to="/developers/adr" class="text-link hover:underline">Browse ADRs ({{ data?.adrs.length ?? 0 }}) →</NuxtLink>
          </div>
        </div>

        <div class="flex flex-col rounded-xl border border-line bg-white p-5">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Next (Changes)</p>
          <p class="mt-1.5 text-sm font-bold text-ink">Where Schild is heading</p>
          <p class="mt-1.5 text-sm leading-relaxed text-slate">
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
          <p class="mt-1 text-sm leading-relaxed text-slate">No RFC needed. Add a failing-before-fix test and update the Feature Spec if behavior changed.</p>
        </div>
        <div class="rounded-lg border border-line bg-paper p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 2 · RFC first</p>
          <p class="mt-1 text-sm font-semibold text-ink">Features, APIs &amp; UI flows</p>
          <p class="mt-1 text-sm leading-relaxed text-slate">Agree on an RFC (<code class="code">draft → accepted</code>), implement with <code class="code">AC-*</code> tests, then fold into the Feature Spec.</p>
        </div>
        <div class="rounded-lg border border-line bg-paper p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 3 · RFC + ADR</p>
          <p class="mt-1 text-sm font-semibold text-ink">Security, crypto &amp; hot path</p>
          <p class="mt-1 text-sm leading-relaxed text-slate">Adds a new or superseding ADR, threat model notes, and an independent peer or adversarial review.</p>
        </div>
      </div>
    </section>
  </div>
</template>

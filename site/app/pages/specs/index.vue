<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import { formatSpecDate, SPEC_AREA_LABEL, SPEC_AREAS, SPEC_STATUS_LABEL, SPEC_STATUSES, type SpecArea, type SpecStatus } from '~/utils/specs'

definePageMeta({ layout: 'specs' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Engineering Specs – Deutschland-Schild',
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: 'English engineering specifications and Architecture Decision Records (ADRs) for Schild, rendered statically from Git.',
})

const { data } = await useAsyncData('specs-index', async () => {
  const [specs, adrs] = await Promise.all([
    queryCollection('specs').order('code', 'ASC').all(),
    queryCollection('adr').order('code', 'ASC').all(),
  ])
  return { specs, adrs }
})

const selectedStatus = ref<SpecStatus | 'all'>('all')
const selectedArea = ref<SpecArea | 'all'>('all')

const filteredSpecs = computed(() => (data.value?.specs ?? []).filter((s) => {
  if (selectedStatus.value !== 'all' && s.status !== selectedStatus.value) return false
  if (selectedArea.value !== 'all' && s.area !== selectedArea.value) return false
  return true
}))
</script>

<template>
  <div class="max-w-5xl py-8 lg:py-12">
    <p class="kicker">Engineering · Spec-Driven Development</p>
    <h1 class="mt-2 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Specifications &amp; Architecture Decisions</h1>
    <p class="mt-4 max-w-[70ch] leading-relaxed text-slate">
      Every non-trivial change starts with a concise English spec PR in <code class="code">specs/</code>, reviewed and agreed before implementation begins.
      Executable interfaces live in <code class="code">contracts/</code>; shipped user documentation lives in German under <NuxtLink to="/doku" class="font-semibold text-link hover:underline">/doku</NuxtLink>.
    </p>

    <div class="mt-6 flex flex-wrap gap-3">
      <a :href="sourceUrl('specs/_template.md')" target="_blank" rel="noopener" class="btn-primary !px-4 !py-2.5 !text-sm">Spec template on GitHub</a>
      <NuxtLink to="/specs/adr/0000-baseline-invariants" class="btn-ghost !px-4 !py-2.5 !text-sm">Baseline invariants (ADR-0000)</NuxtLink>
      <NuxtLink to="/api" class="btn-ghost !px-4 !py-2.5 !text-sm">OpenAPI reference</NuxtLink>
    </div>

    <section class="mt-10 grid gap-3 sm:grid-cols-3" aria-label="Workflow tiers">
      <div class="rounded-xl border border-line bg-paper p-4">
        <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 1 · Direct PR</p>
        <p class="mt-1 text-sm font-semibold text-ink">Bug fixes &amp; refactors</p>
        <p class="mt-1 text-xs leading-relaxed text-slate">No spec required. Ship with a regression test that fails without the fix.</p>
      </div>
      <div class="rounded-xl border border-line bg-paper p-4">
        <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 2 · Spec-First PR</p>
        <p class="mt-1 text-sm font-semibold text-ink">Features, APIs &amp; UI flows</p>
        <p class="mt-1 text-xs leading-relaxed text-slate">Merge spec PR (<code class="code">draft → accepted</code>) first, then implement with <code class="code">AC-*</code> tests and user docs.</p>
      </div>
      <div class="rounded-xl border border-line bg-paper p-4">
        <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 3 · Spec + ADR</p>
        <p class="mt-1 text-sm font-semibold text-ink">Security, crypto &amp; hot path</p>
        <p class="mt-1 text-xs leading-relaxed text-slate">Adds an ADR, threat model, and an independent peer or fresh-context adversarial review.</p>
      </div>
    </section>

    <section class="mt-12 border-t border-line pt-8" aria-labelledby="specs-heading">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 id="specs-heading" class="text-2xl font-bold tracking-tight">Feature Specifications</h2>
          <p class="mt-1 text-sm text-slate">Filter by lifecycle status or system area.</p>
        </div>
        <a :href="sourceUrl('specs/README.md')" target="_blank" rel="noopener" class="text-sm font-semibold text-link hover:underline">Workflow guide →</a>
      </div>

      <div class="mt-5 flex flex-wrap items-center gap-2" role="group" aria-label="Filter by status">
        <button
          class="rounded-full px-3 py-1 text-xs font-semibold transition"
          :class="selectedStatus === 'all' ? 'bg-ink text-white' : 'bg-mist text-slate hover:text-ink'"
          @click="selectedStatus = 'all'"
        >
          All statuses
        </button>
        <button
          v-for="st in SPEC_STATUSES"
          :key="st"
          class="rounded-full px-3 py-1 text-xs font-semibold transition"
          :class="selectedStatus === st ? 'bg-ink text-white' : 'bg-mist text-slate hover:text-ink'"
          @click="selectedStatus = st"
        >
          {{ SPEC_STATUS_LABEL[st] }}
        </button>
      </div>

      <div class="mt-2.5 flex flex-wrap items-center gap-2" role="group" aria-label="Filter by area">
        <button
          class="rounded-md border px-2.5 py-1 text-xs font-medium transition"
          :class="selectedArea === 'all' ? 'border-ink bg-paper font-semibold text-ink' : 'border-line text-slate hover:border-ink hover:text-ink'"
          @click="selectedArea = 'all'"
        >
          All areas
        </button>
        <button
          v-for="area in SPEC_AREAS"
          :key="area"
          class="rounded-md border px-2.5 py-1 text-xs font-medium transition"
          :class="selectedArea === area ? 'border-ink bg-paper font-semibold text-ink' : 'border-line text-slate hover:border-ink hover:text-ink'"
          @click="selectedArea = area"
        >
          {{ SPEC_AREA_LABEL[area] }}
        </button>
      </div>

      <ul v-if="filteredSpecs.length" class="mt-6 grid gap-3 md:grid-cols-2">
        <li v-for="s in filteredSpecs" :key="s.path">
          <NuxtLink :to="s.path" class="group flex h-full flex-col rounded-xl border border-line p-5 transition hover:border-ink">
            <div class="flex flex-wrap items-center gap-2">
              <span class="spec-id">{{ s.code }}</span>
              <SpecStatusBadge :status="s.status" />
              <span class="rounded bg-mist px-1.5 py-0.5 font-mono text-[11px] text-slate">Tier {{ s.tier }}</span>
              <span class="rounded bg-paper px-1.5 py-0.5 text-[11px] font-medium text-slate ring-1 ring-line">{{ SPEC_AREA_LABEL[s.area] }}</span>
            </div>
            <span class="mt-3 block text-base font-semibold text-ink group-hover:underline">{{ s.title }}</span>
            <span v-if="s.summary" class="mt-1.5 block text-sm leading-relaxed text-slate">{{ s.summary }}</span>
            <span v-if="s.updated" class="mt-auto pt-3 font-mono text-xs text-slate">Updated {{ formatSpecDate(s.updated) }}</span>
          </NuxtLink>
        </li>
      </ul>
      <p v-else class="mt-6 rounded-xl border border-line bg-paper p-6 text-sm text-slate">
        No specifications match the selected filter.
      </p>
    </section>

    <section class="mt-14 border-t border-line pt-8" aria-labelledby="adr-heading">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 id="adr-heading" class="text-2xl font-bold tracking-tight">Architecture Decision Records (ADRs)</h2>
          <p class="mt-1 text-sm text-slate">One concise file per enduring architectural constraint.</p>
        </div>
        <NuxtLink to="/specs/adr" class="text-sm font-semibold text-link hover:underline">All ADRs →</NuxtLink>
      </div>

      <ul class="mt-5 grid gap-3 md:grid-cols-2">
        <li v-for="a in data?.adrs ?? []" :key="a.path">
          <NuxtLink :to="a.path" class="group flex h-full flex-col rounded-xl border border-line p-5 transition hover:border-ink">
            <div class="flex flex-wrap items-center gap-2">
              <span class="spec-id">{{ a.code }}</span>
              <SpecStatusBadge :status="a.status" />
              <span v-if="a.date" class="font-mono text-xs text-slate">{{ formatSpecDate(a.date) }}</span>
            </div>
            <span class="mt-3 block text-base font-semibold text-ink group-hover:underline">{{ a.title }}</span>
            <span v-if="a.summary" class="mt-1.5 block text-sm leading-relaxed text-slate">{{ a.summary }}</span>
          </NuxtLink>
        </li>
      </ul>
    </section>

    <p class="mt-12 border-t border-line pt-6 text-xs leading-relaxed text-slate">
      Looking for historical prototype specs (<code class="code">MVP-01..39</code>) or legacy <code class="code">D01..D115</code> decisions? They live read-only in Git under
      <a :href="sourceUrl('docs/archive/mvp-specs/README.md')" target="_blank" rel="noopener" class="font-semibold text-link hover:underline">docs/archive/</a>.
    </p>
  </div>
</template>

<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import { ADR_SCOPE_LABEL, ADR_SCOPES, formatSpecDate, type AdrScope } from '~/utils/specs'

definePageMeta({ layout: 'developers' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Architecture Decision Records – Developers – Deutschland-Schild',
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: 'Architecture Decision Records (ADRs) documenting enduring technical constraints across Schild components.',
})

const { data: adrs } = await useAsyncData('adr-index', () =>
  queryCollection('adr').order('code', 'ASC').all())

const selectedScope = ref<AdrScope | 'all'>('all')

const activeScopes = computed(() => {
  const present = new Set((adrs.value ?? []).map(a => a.scope))
  return ADR_SCOPES.filter(s => present.has(s))
})

const filtered = computed(() => (adrs.value ?? []).filter((a) => {
  if (selectedScope.value !== 'all' && a.scope !== selectedScope.value) return false
  return true
}))
</script>

<template>
  <div class="max-w-5xl py-8 lg:py-12">
    <nav class="flex items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
      <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
      <span aria-hidden="true">/</span>
      <span class="text-ink">ADRs</span>
    </nav>

    <h1 class="mt-3 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Architecture Decision Records</h1>
    <p class="mt-4 max-w-[70ch] leading-relaxed text-slate">
      One concise Markdown file per enduring architectural constraint in <code class="code">specs/adr/</code>.
      ADRs are immutable once accepted — to reverse or narrow a constraint, open a Tier 3 RFC and a new ADR that supersedes it.
    </p>

    <div class="mt-6 flex flex-wrap gap-3">
      <a :href="sourceUrl('specs/adr/_template.md')" target="_blank" rel="noopener" class="btn-primary !px-4 !py-2.5 !text-sm">ADR template on GitHub</a>
      <NuxtLink to="/developers/features" class="btn-ghost !px-4 !py-2.5 !text-sm">Browse Feature Specs</NuxtLink>
    </div>

    <div class="mt-8 flex flex-wrap items-center gap-2" role="group" aria-label="Filter by component scope">
      <button
        class="rounded-full px-3 py-1 text-xs font-semibold transition"
        :class="selectedScope === 'all' ? 'bg-ink text-white' : 'bg-mist text-slate hover:text-ink'"
        @click="selectedScope = 'all'"
      >
        All components ({{ adrs?.length ?? 0 }})
      </button>
      <button
        v-for="s in activeScopes"
        :key="s"
        class="rounded-full px-3 py-1 text-xs font-semibold transition"
        :class="selectedScope === s ? 'bg-ink text-white' : 'bg-mist text-slate hover:text-ink'"
        @click="selectedScope = s"
      >
        {{ ADR_SCOPE_LABEL[s] }}
      </button>
    </div>

    <ul v-if="filtered.length" class="mt-6 grid gap-3 md:grid-cols-2">
      <li v-for="a in filtered" :key="a.path">
        <NuxtLink :to="a.path" class="group flex h-full flex-col rounded-xl border border-line p-5 transition hover:border-ink">
          <div class="flex flex-wrap items-center gap-2">
            <span class="spec-id">{{ a.code }}</span>
            <SpecStatusBadge :status="a.status" />
            <span class="rounded bg-paper px-1.5 py-0.5 text-[11px] font-medium text-slate ring-1 ring-line">{{ ADR_SCOPE_LABEL[a.scope] }}</span>
            <span v-if="a.date" class="font-mono text-xs text-slate">{{ formatSpecDate(a.date) }}</span>
          </div>
          <span class="mt-3 block text-base font-semibold text-ink group-hover:underline">{{ a.title }}</span>
          <span v-if="a.summary" class="mt-1.5 block text-sm leading-relaxed text-slate">{{ a.summary }}</span>
        </NuxtLink>
      </li>
    </ul>
    <p v-else class="mt-6 rounded-xl border border-line bg-paper p-6 text-sm text-slate">
      No ADRs match the selected component scope.
    </p>
  </div>
</template>

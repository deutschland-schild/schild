<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import {
  formatSpecDate,
  RFC_STATUSES,
  SPEC_AREA_LABEL,
  SPEC_AREAS,
  SPEC_STATUS_LABEL,
  type RfcStatus,
  type SpecArea,
} from '~/utils/specs'

definePageMeta({ layout: 'developers' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'RFCs – Developers – Deutschland-Schild',
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: 'Request for Comments (RFC) change proposals reviewed before implementation in Schild.',
})

const { data: rfcs } = await useAsyncData('rfcs-index', () =>
  queryCollection('rfcs').order('code', 'ASC').all())

const selectedStatus = ref<RfcStatus | 'all'>('all')
const selectedArea = ref<SpecArea | 'all'>('all')

const filtered = computed(() => (rfcs.value ?? []).filter((r) => {
  if (selectedStatus.value !== 'all' && r.status !== selectedStatus.value) return false
  if (selectedArea.value !== 'all' && r.area !== selectedArea.value) return false
  return true
}))
</script>

<template>
  <div class="max-w-5xl py-8 lg:py-12">
    <nav class="flex items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
      <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
      <span aria-hidden="true">/</span>
      <span class="text-ink">RFCs</span>
    </nav>

    <h1 class="mt-3 text-3xl font-bold tracking-tight text-balance sm:text-4xl">RFCs (Change Proposals)</h1>
    <p class="mt-4 max-w-[70ch] leading-relaxed text-slate">
      Every Tier 2 or Tier 3 change starts as a focused RFC in <code class="code">specs/rfcs/</code>.
      The team aligns on scope, contracts, and acceptance criteria (<code class="code">AC-*</code>) before implementation begins.
      Once shipped, the resulting behaviour lives permanently in <NuxtLink to="/developers/features" class="font-semibold text-link hover:underline">Feature Specs</NuxtLink>.
    </p>

    <div class="mt-6 flex flex-wrap gap-3">
      <a :href="sourceUrl('specs/rfcs/_template.md')" target="_blank" rel="noopener" class="btn-primary !px-4 !py-2.5 !text-sm">RFC template on GitHub</a>
      <a :href="sourceUrl('specs/README.md')" target="_blank" rel="noopener" class="btn-ghost !px-4 !py-2.5 !text-sm">Workflow guide</a>
    </div>

    <div class="mt-8 flex flex-wrap items-center gap-2" role="group" aria-label="Filter by status">
      <button
        class="rounded-full px-3 py-1 text-xs font-semibold transition"
        :class="selectedStatus === 'all' ? 'bg-ink text-white' : 'bg-mist text-slate hover:text-ink'"
        @click="selectedStatus = 'all'"
      >
        All statuses ({{ rfcs?.length ?? 0 }})
      </button>
      <button
        v-for="st in RFC_STATUSES"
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

    <ul v-if="filtered.length" class="mt-6 grid gap-3 md:grid-cols-2">
      <li v-for="r in filtered" :key="r.path">
        <NuxtLink :to="r.path" class="group flex h-full flex-col rounded-xl border border-line p-5 transition hover:border-ink">
          <div class="flex flex-wrap items-center gap-2">
            <span class="spec-id">{{ r.code }}</span>
            <SpecStatusBadge :status="r.status" />
            <span class="rounded bg-mist px-1.5 py-0.5 font-mono text-[11px] text-slate">Tier {{ r.tier }}</span>
            <span class="rounded bg-paper px-1.5 py-0.5 text-[11px] font-medium text-slate ring-1 ring-line">{{ SPEC_AREA_LABEL[r.area] }}</span>
          </div>
          <span class="mt-3 block text-base font-semibold text-ink group-hover:underline">{{ r.title }}</span>
          <span v-if="r.summary" class="mt-1.5 block text-sm leading-relaxed text-slate">{{ r.summary }}</span>
          <span v-if="r.updated" class="mt-auto pt-3 font-mono text-xs text-slate">Updated {{ formatSpecDate(r.updated) }}</span>
        </NuxtLink>
      </li>
    </ul>
    <p v-else class="mt-6 rounded-xl border border-line bg-paper p-6 text-sm text-slate">
      No RFCs match the selected filter.
    </p>
  </div>
</template>

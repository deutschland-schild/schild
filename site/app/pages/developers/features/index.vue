<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import {
  FEATURE_DOMAIN_LABEL,
  FEATURE_DOMAIN_SHORT,
  FEATURE_DOMAINS,
  FEATURE_STATUSES,
  formatSpecDate,
  SPEC_STATUS_LABEL,
  type FeatureDomain,
  type FeatureStatus,
} from '~/utils/specs'

definePageMeta({ layout: 'developers' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Feature Specs – Developers – Deutschland-Schild',
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: 'Code-verified living feature specifications for every capability in Schild.',
})

const { data: features } = await useAsyncData('features-index', () =>
  queryCollection('features').order('code', 'ASC').all())

const selectedDomain = ref<FeatureDomain | 'all'>('all')
const selectedStatus = ref<FeatureStatus | 'all'>('all')

const filtered = computed(() => (features.value ?? []).filter((f) => {
  if (selectedDomain.value !== 'all' && f.domain !== selectedDomain.value) return false
  if (selectedStatus.value !== 'all' && f.status !== selectedStatus.value) return false
  return true
}))
</script>

<template>
  <div class="max-w-5xl py-8 lg:py-12">
    <nav class="flex items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
      <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
      <span aria-hidden="true">/</span>
      <span class="text-ink">Feature Specs</span>
    </nav>

    <h1 class="mt-3 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Living Feature Specifications</h1>
    <p class="mt-4 max-w-[70ch] leading-relaxed text-slate">
      Each document in <code class="code">specs/features/</code> describes what Schild actually does on <code class="code">main</code> today —
      behaviour, interfaces, limits, failure modes, and exact code/test anchors. Whenever a PR changes shipped behaviour, the matching Feature Spec is updated in the same PR.
    </p>

    <div class="mt-6 flex flex-wrap gap-3">
      <a :href="sourceUrl('specs/features/_template.md')" target="_blank" rel="noopener" class="btn-primary !px-4 !py-2.5 !text-sm">Feature spec template</a>
      <NuxtLink to="/developers/rfcs" class="btn-ghost !px-4 !py-2.5 !text-sm">Propose a change (RFC)</NuxtLink>
    </div>

    <div class="mt-8 flex flex-wrap items-center gap-2" role="group" aria-label="Filter by domain">
      <button
        class="rounded-full px-3 py-1 text-xs font-semibold transition"
        :class="selectedDomain === 'all' ? 'bg-ink text-white' : 'bg-mist text-slate hover:text-ink'"
        @click="selectedDomain = 'all'"
      >
        All domains ({{ features?.length ?? 0 }})
      </button>
      <button
        v-for="d in FEATURE_DOMAINS"
        :key="d"
        class="rounded-full px-3 py-1 text-xs font-semibold transition"
        :class="selectedDomain === d ? 'bg-ink text-white' : 'bg-mist text-slate hover:text-ink'"
        @click="selectedDomain = d"
      >
        {{ FEATURE_DOMAIN_LABEL[d] }}
      </button>
    </div>

    <div class="mt-2.5 flex flex-wrap items-center gap-2" role="group" aria-label="Filter by status">
      <button
        class="rounded-md border px-2.5 py-1 text-xs font-medium transition"
        :class="selectedStatus === 'all' ? 'border-ink bg-paper font-semibold text-ink' : 'border-line text-slate hover:border-ink hover:text-ink'"
        @click="selectedStatus = 'all'"
      >
        All statuses
      </button>
      <button
        v-for="st in FEATURE_STATUSES"
        :key="st"
        class="rounded-md border px-2.5 py-1 text-xs font-medium transition"
        :class="selectedStatus === st ? 'border-ink bg-paper font-semibold text-ink' : 'border-line text-slate hover:border-ink hover:text-ink'"
        @click="selectedStatus = st"
      >
        {{ SPEC_STATUS_LABEL[st] }}
      </button>
    </div>

    <ul v-if="filtered.length" class="mt-6 grid gap-3 md:grid-cols-2">
      <li v-for="f in filtered" :key="f.path">
        <NuxtLink :to="f.path" class="group flex h-full flex-col rounded-xl border border-line p-5 transition hover:border-ink">
          <div class="flex flex-wrap items-center gap-2">
            <span class="spec-id">{{ f.code }}</span>
            <SpecStatusBadge :status="f.status" />
            <span class="rounded bg-paper px-1.5 py-0.5 text-[11px] font-medium text-slate ring-1 ring-line">{{ FEATURE_DOMAIN_SHORT[f.domain] }}</span>
          </div>
          <span class="mt-3 block text-base font-semibold text-ink group-hover:underline">{{ f.title }}</span>
          <span v-if="f.summary" class="mt-1.5 block text-sm leading-relaxed text-slate">{{ f.summary }}</span>
          <span v-if="f.updated" class="mt-auto pt-3 font-mono text-xs text-slate">Verified {{ formatSpecDate(f.updated) }}</span>
        </NuxtLink>
      </li>
    </ul>
    <p v-else class="mt-6 rounded-xl border border-line bg-paper p-6 text-sm text-slate">
      No feature specifications match the selected filter.
    </p>
  </div>
</template>

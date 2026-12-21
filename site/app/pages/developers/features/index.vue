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

    <h1 class="mt-3 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Feature reference</h1>
    <p class="mt-3 max-w-[65ch] leading-relaxed text-slate">
      Explore gateway behaviour, configuration and known limits on <code class="code">main</code>. Each spec points to the implementation and its tests.
    </p>

    <div class="mt-6 flex flex-wrap items-center gap-2 text-sm font-semibold">
      <select v-model="selectedDomain" aria-label="Filter by domain" class="max-w-full rounded-lg border border-line bg-white p-2">
        <option value="all">All domains</option>
        <option v-for="domain in FEATURE_DOMAINS" :key="domain" :value="domain">{{ FEATURE_DOMAIN_LABEL[domain] }}</option>
      </select>
      <select v-model="selectedStatus" aria-label="Filter by status" class="rounded-lg border border-line bg-white p-2">
        <option value="all">All statuses</option>
        <option v-for="status in FEATURE_STATUSES" :key="status" :value="status">{{ SPEC_STATUS_LABEL[status] }}</option>
      </select>
      <span class="ml-auto text-slate" role="status">{{ filtered.length }} of {{ features?.length ?? 0 }}</span>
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
    <div class="mt-8 flex flex-wrap gap-5 border-t border-line pt-5 text-sm font-semibold text-link">
      <a :href="sourceUrl('specs/features/_template.md')" class="hover:underline">Feature spec template ↗</a>
      <NuxtLink to="/developers/rfcs" class="hover:underline">Propose a change (RFC) →</NuxtLink>
    </div>
  </div>
</template>

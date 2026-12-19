<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import { formatSpecDate } from '~/utils/specs'

definePageMeta({ layout: 'developers' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Architecture Decision Records – Developers – Deutschland-Schild',
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: 'Architecture Decision Records (ADRs) documenting enduring technical constraints in Schild.',
})

const { data: adrs } = await useAsyncData('adr-index', () =>
  queryCollection('adr').order('code', 'ASC').all())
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

    <ul class="mt-10 grid gap-3 md:grid-cols-2">
      <li v-for="a in adrs ?? []" :key="a.path">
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
  </div>
</template>

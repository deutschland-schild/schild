<script setup lang="ts">
import { REPO_URL, sourceUrl } from '~/utils/release'
import { formatSpecDate, specSourceFile } from '~/utils/specs'

definePageMeta({ layout: 'developers' })

const { data: page } = await useAsyncData('developers-roadmap', () =>
  queryCollection('roadmap').first())

if (!page.value) throw createError({ statusCode: 404, statusMessage: 'Roadmap not found', fatal: true })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Roadmap – Developers – Deutschland-Schild',
})
useSeoMeta({
  description: () => page.value?.summary ?? 'Target product and engineering roadmap for Schild backed by GitHub Milestones.',
  ogLocale: 'en_US',
})

const toc = computed(() => page.value?.body?.toc?.links ?? [])
const file = specSourceFile('/developers/roadmap')
</script>

<template>
  <DeveloperArticle v-if="page" :toc="toc">
    <nav class="flex flex-wrap items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
      <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
      <span aria-hidden="true">/</span>
      <span class="text-ink">Roadmap</span>
    </nav>

    <div class="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-line bg-paper px-4 py-3 text-xs">
      <span class="spec-id">ROADMAP</span>
      <span class="rounded bg-white px-2 py-0.5 font-medium text-slate ring-1 ring-line">Strategy</span>
      <span v-if="page.updated" class="font-mono text-slate">Updated {{ formatSpecDate(page.updated) }}</span>
      <a v-if="file" :href="sourceUrl(file)" target="_blank" rel="noopener" class="ml-auto font-semibold text-link hover:underline">Source on GitHub ↗</a>
    </div>

    <div class="mt-5 flex flex-wrap items-center gap-3">
      <a :href="`${REPO_URL}/milestones`" target="_blank" rel="noopener" class="btn-primary !px-4 !py-2.5 !text-sm">GitHub Milestones (Release Plan) ↗</a>
      <a :href="`${REPO_URL}/pulls`" target="_blank" rel="noopener" class="btn-ghost !px-4 !py-2.5 !text-sm">Open Pull Requests ↗</a>
      <a :href="`${REPO_URL}/issues`" target="_blank" rel="noopener" class="btn-ghost !px-4 !py-2.5 !text-sm">GitHub Issues ↗</a>
    </div>

    <ContentRenderer :value="page" class="doku-prose prose prose-slate mt-6 max-w-none" />

    <div class="mt-12 border-t border-line pt-6 text-sm text-slate flex flex-wrap gap-4">
      <NuxtLink to="/developers/rfcs" class="font-semibold text-link hover:underline">View RFCs →</NuxtLink>
      <NuxtLink to="/developers/features" class="font-semibold text-link hover:underline">Browse Shipped Feature Specs →</NuxtLink>
    </div>
  </DeveloperArticle>
</template>

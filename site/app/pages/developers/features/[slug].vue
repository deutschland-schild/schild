<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import { FEATURE_DOMAIN_SHORT, formatSpecDate, specSourceFile } from '~/utils/specs'

definePageMeta({ layout: 'developers' })

const route = useRoute()
const slug = String(route.params.slug).replace(/\/+$/, '').toLowerCase()
const path = `/developers/features/${slug}`

const { data: page } = await useAsyncData(`feature-${path}`, () =>
  queryCollection('features').path(path).first())

if (!page.value) throw createError({ statusCode: 404, statusMessage: 'Feature spec not found', fatal: true })

useHead({
  htmlAttrs: { lang: 'en' },
  title: () => `${page.value?.code}: ${page.value?.title} – Feature Specs – Developers – Deutschland-Schild`,
})
useSeoMeta({
  description: () => page.value?.summary ?? page.value?.description,
})

const toc = computed(() => page.value?.body?.toc?.links ?? [])
const file = computed(() => specSourceFile(path))
</script>

<template>
  <DeveloperArticle v-if="page" :toc="toc">
    <nav class="flex flex-wrap items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
      <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
      <span aria-hidden="true">/</span>
      <NuxtLink to="/developers/features" class="hover:text-ink">Features</NuxtLink>
      <span aria-hidden="true">/</span>
      <span class="font-mono text-ink">{{ page.code }}</span>
    </nav>

    <div class="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-line bg-paper px-4 py-3 text-xs">
      <span class="spec-id">{{ page.code }}</span>
      <SpecStatusBadge :status="page.status" />
      <span class="rounded bg-white px-2 py-0.5 font-medium text-slate ring-1 ring-line">{{ FEATURE_DOMAIN_SHORT[page.domain] }}</span>
      <span v-if="page.updated" class="font-mono text-slate">Verified {{ formatSpecDate(page.updated) }}</span>
      <a v-if="file" :href="sourceUrl(file)" target="_blank" rel="noopener" class="ml-auto font-semibold text-link hover:underline">Source on GitHub ↗</a>
    </div>

    <ContentRenderer :value="page" class="doku-prose prose prose-slate mt-6 max-w-none" />

    <div class="mt-12 border-t border-line pt-6 text-sm text-slate">
      <NuxtLink to="/developers/features" class="font-semibold text-link hover:underline">← All Feature Specs</NuxtLink>
    </div>
  </DeveloperArticle>
</template>

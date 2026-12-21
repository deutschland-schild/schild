<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import { specSourceFile } from '~/utils/specs'

definePageMeta({ layout: 'developers' })

const route = useRoute()
const slug = String(route.params.slug).replace(/\/+$/, '').toLowerCase()
const path = `/developers/contracts/${slug}`

const { data: page } = await useAsyncData(`contract-${path}`, () =>
  queryCollection('contracts').path(path).first())

if (!page.value) throw createError({ statusCode: 404, statusMessage: 'Contract spec not found', fatal: true })

useHead({
  htmlAttrs: { lang: 'en' },
  title: () => `${page.value?.title ?? slug} – Contracts – Developers – Deutschland-Schild`,
})
useSeoMeta({
  description: () => page.value?.description,
})

const toc = computed(() => page.value?.body?.toc?.links ?? [])
const file = computed(() => specSourceFile(path))
</script>

<template>
  <DeveloperArticle v-if="page" :toc="toc">
    <nav class="flex flex-wrap items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
      <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
      <span aria-hidden="true">/</span>
      <NuxtLink to="/developers/contracts" class="hover:text-ink">Contracts</NuxtLink>
      <span aria-hidden="true">/</span>
      <span class="font-mono text-ink">{{ slug }}.md</span>
    </nav>

    <div class="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-line bg-paper px-4 py-3 text-xs">
      <span class="spec-id">contracts/{{ slug }}.md</span>
      <span class="rounded bg-white px-2 py-0.5 font-medium text-slate ring-1 ring-line">Executable Contract</span>
      <a v-if="file" :href="sourceUrl(file)" target="_blank" rel="noopener" class="ml-auto font-semibold text-link hover:underline">Source on GitHub ↗</a>
    </div>

    <ContentRenderer :value="page" class="doku-prose prose prose-slate mt-6 max-w-none" />

    <div class="mt-12 border-t border-line pt-6 text-sm text-slate">
      <NuxtLink to="/developers/contracts" class="font-semibold text-link hover:underline">← All Contracts</NuxtLink>
    </div>
  </DeveloperArticle>
</template>

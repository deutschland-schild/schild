<script setup lang="ts">
import { sourceUrl } from '~/utils/release'

definePageMeta({ layout: 'developers' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Contracts – Developers – Deutschland-Schild',
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: 'Executable wire, rule, storage, cluster, and safety contract specifications in Schild, cross-checked in Go and Python.',
})

const { data: contracts } = await useAsyncData('contracts-index', () =>
  queryCollection('contracts').order('path', 'ASC').all())
</script>

<template>
  <div class="max-w-5xl py-8 lg:py-12">
    <nav class="flex items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
      <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
      <span aria-hidden="true">/</span>
      <span class="text-ink">Contracts</span>
    </nav>

    <h1 class="mt-3 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Contract Specifications</h1>
    <p class="mt-4 max-w-[70ch] leading-relaxed text-slate">
      Rendered directly from <code class="code">contracts/*.md</code>. Every contract is backed by JSON Schemas and golden test vectors verified identically by Go (<code class="code">contract/</code>) and an independent Python implementation (<code class="code">make contracts-test</code>).
    </p>

    <div class="mt-6 flex flex-wrap gap-3">
      <a :href="sourceUrl('contracts/README.md')" target="_blank" rel="noopener" class="btn-primary !px-4 !py-2.5 !text-sm">contracts/README.md on GitHub</a>
      <NuxtLink to="/api" class="btn-ghost !px-4 !py-2.5 !text-sm">Gateway Agent OpenAPI</NuxtLink>
      <a :href="sourceUrl('contracts/api/integration.openapi.yaml')" target="_blank" rel="noopener" class="btn-ghost !px-4 !py-2.5 !text-sm">Portal Integration OpenAPI ↗</a>
      <a :href="sourceUrl('contracts/api/client-dashboard.openapi.yaml')" target="_blank" rel="noopener" class="btn-ghost !px-4 !py-2.5 !text-sm">Client Dashboard OpenAPI ↗</a>
    </div>

    <ul class="mt-10 grid gap-3 md:grid-cols-2">
      <li v-for="c in contracts ?? []" :key="c.path">
        <NuxtLink :to="c.path" class="group flex h-full flex-col rounded-xl border border-line p-5 transition hover:border-ink">
          <span class="spec-id">{{ c.slug }}.md</span>
          <span class="mt-3 block text-base font-semibold text-ink group-hover:underline">{{ c.title || c.slug }}</span>
          <span v-if="c.description" class="mt-1.5 line-clamp-3 block text-sm leading-relaxed text-slate">{{ c.description }}</span>
        </NuxtLink>
      </li>
    </ul>
  </div>
</template>

<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import { formatSpecDate, githubRefUrl, SPEC_AREA_LABEL, specSourceFile } from '~/utils/specs'

definePageMeta({ layout: 'developers' })

const route = useRoute()
const slug = String(route.params.slug).replace(/\/+$/, '').toLowerCase()
const path = `/developers/rfcs/${slug}`

const { data: page } = await useAsyncData(`rfc-${path}`, () =>
  queryCollection('rfcs').path(path).first())

if (!page.value) throw createError({ statusCode: 404, statusMessage: 'RFC not found', fatal: true })

useHead({
  htmlAttrs: { lang: 'en' },
  title: () => `${page.value?.code}: ${page.value?.title} – RFCs – Developers – Deutschland-Schild`,
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: () => page.value?.summary ?? page.value?.description,
})

const toc = computed(() => page.value?.body?.toc?.links ?? [])
const file = computed(() => specSourceFile(path))
const issueLink = computed(() => githubRefUrl(page.value?.issue))
const prLink = computed(() => githubRefUrl(page.value?.pr))

const activeId = ref('')
onMounted(() => {
  const obs = new IntersectionObserver((entries) => {
    for (const e of entries) if (e.isIntersecting) activeId.value = e.target.id
  }, { rootMargin: '-80px 0px -70% 0px' })
  document.querySelectorAll('article h2[id]').forEach(h => obs.observe(h))
  onBeforeUnmount(() => obs.disconnect())
})
</script>

<template>
  <div v-if="page" class="flex gap-10 py-8 lg:py-10">
    <article class="min-w-0 flex-1">
      <nav class="flex flex-wrap items-center gap-x-2 text-sm text-slate" aria-label="Breadcrumb">
        <NuxtLink to="/developers" class="hover:text-ink">Developers</NuxtLink>
        <span aria-hidden="true">/</span>
        <NuxtLink to="/developers/rfcs" class="hover:text-ink">RFCs</NuxtLink>
        <span aria-hidden="true">/</span>
        <span class="font-mono text-ink">{{ page.code }}</span>
      </nav>

      <div class="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-line bg-paper px-4 py-3 text-xs">
        <span class="spec-id">{{ page.code }}</span>
        <SpecStatusBadge :status="page.status" />
        <span class="rounded bg-mist px-2 py-0.5 font-mono text-slate">Tier {{ page.tier }}</span>
        <span class="rounded bg-white px-2 py-0.5 font-medium text-slate ring-1 ring-line">{{ SPEC_AREA_LABEL[page.area] }}</span>
        <span v-if="page.updated" class="font-mono text-slate">Updated {{ formatSpecDate(page.updated) }}</span>
        <a v-if="issueLink" :href="issueLink.href" target="_blank" rel="noopener" class="font-mono text-link hover:underline">Issue {{ issueLink.label }}</a>
        <a v-if="prLink" :href="prLink.href" target="_blank" rel="noopener" class="font-mono text-link hover:underline">PR {{ prLink.label }}</a>
        <a v-if="file" :href="sourceUrl(file)" target="_blank" rel="noopener" class="ml-auto font-semibold text-link hover:underline">Source on GitHub ↗</a>
      </div>

      <ContentRenderer :value="page" class="doku-prose prose prose-slate mt-6 max-w-none" />

      <div class="mt-12 border-t border-line pt-6 text-sm text-slate">
        <NuxtLink to="/developers/rfcs" class="font-semibold text-link hover:underline">← All RFCs</NuxtLink>
      </div>
    </article>

    <aside class="hidden w-56 shrink-0 xl:block">
      <div v-if="toc.length" class="sticky top-[calc(var(--doku-header,3.5rem)+1rem)] max-h-[calc(100vh-var(--doku-header,3.5rem)-2rem)] overflow-y-auto overscroll-contain">
        <p class="mb-3 text-xs font-semibold tracking-wide text-ink uppercase">On this page</p>
        <ul class="space-y-0.5 border-l border-line text-sm">
          <li v-for="l in toc" :key="l.id">
            <a :href="`#${l.id}`" class="-ml-px block rounded-r-md border-l-2 py-1 pr-2 pl-3 leading-snug transition" :class="activeId === l.id ? 'border-ink-800 bg-mist font-semibold text-ink' : 'border-transparent text-slate hover:bg-mist hover:text-ink'">{{ l.text }}</a>
          </li>
        </ul>
      </div>
    </aside>
  </div>
</template>

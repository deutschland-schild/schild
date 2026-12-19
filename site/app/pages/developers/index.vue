<script setup lang="ts">
import { sourceUrl } from '~/utils/release'
import {
  ADR_SCOPE_LABEL,
  FEATURE_DOMAIN_LABEL,
  FEATURE_DOMAINS,
  formatSpecDate,
  type FeatureDomain,
} from '~/utils/specs'

definePageMeta({ layout: 'developers' })

useHead({
  htmlAttrs: { lang: 'en' },
  title: 'Developers – Deutschland-Schild',
  meta: [{ name: 'robots', content: 'noindex, nofollow' }],
})
useSeoMeta({
  description: 'Schild Developers Hub: Living Feature Specs, Executable Contracts, Architecture Decision Records (ADRs), RFCs, and OpenAPI reference.',
})

const { data } = await useAsyncData('developers-overview', async () => {
  const [features, contracts, adrs, rfcs] = await Promise.all([
    queryCollection('features').order('code', 'ASC').all(),
    queryCollection('contracts').order('path', 'ASC').all(),
    queryCollection('adr').order('code', 'ASC').all(),
    queryCollection('rfcs').order('code', 'ASC').all(),
  ])
  return { features, contracts, adrs, rfcs }
})

const featuresByDomain = computed(() => {
  const grouped: Record<FeatureDomain, typeof data.value.features> = {
    core: [],
    protection: [],
    platform: [],
  }
  for (const f of data.value?.features ?? []) {
    grouped[f.domain as FeatureDomain]?.push(f)
  }
  return FEATURE_DOMAINS.map(domain => ({
    domain,
    label: FEATURE_DOMAIN_LABEL[domain],
    items: grouped[domain],
  }))
})
</script>

<template>
  <div class="max-w-5xl py-8 lg:py-12">
    <p class="kicker">Developers · Spec-Driven Engineering</p>
    <h1 class="mt-2 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Build on &amp; with Schild</h1>
    <p class="mt-4 max-w-[70ch] leading-relaxed text-slate">
      The single engineering source of truth for human contributors and AI coding agents — rendered directly from Git.
      Living Feature Specs document shipped reality on <code class="code">main</code>, Contracts specify machine-verified wire and rule semantics,
      ADRs lock enduring architectural constraints, and RFCs govern new changes before code is written.
      German operator documentation lives under <NuxtLink to="/doku" class="font-semibold text-link hover:underline">/doku</NuxtLink>.
    </p>

    <div class="mt-5 flex flex-wrap gap-3">
      <NuxtLink to="/developers/roadmap" class="btn-primary !px-4 !py-2.5 !text-sm">Product &amp; Engineering Roadmap →</NuxtLink>
      <NuxtLink to="/api" class="btn-ghost !px-4 !py-2.5 !text-sm">OpenAPI Reference</NuxtLink>
    </div>

    <div class="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4" aria-label="Engineering pillars">
      <NuxtLink to="/developers/features" class="group flex flex-col rounded-xl border border-line bg-white p-5 transition hover:border-ink">
        <div class="flex items-center justify-between gap-2">
          <span class="font-mono text-xs font-semibold text-slate uppercase">Reality</span>
          <span class="rounded-full bg-mist px-2.5 py-0.5 font-mono text-xs font-semibold text-ink">{{ data?.features.length ?? 0 }}</span>
        </div>
        <h2 class="mt-2.5 text-lg font-bold tracking-tight text-ink group-hover:underline">Feature Specs</h2>
        <p class="mt-1.5 text-xs leading-relaxed text-slate">
          Code-verified living specs (<code class="code">FEAT-01</code>–<code class="code">FEAT-17</code>) updated in the same PR whenever behavior changes.
        </p>
        <span class="mt-auto pt-4 text-xs font-semibold text-link">Browse features →</span>
      </NuxtLink>

      <NuxtLink to="/developers/contracts" class="group flex flex-col rounded-xl border border-line bg-white p-5 transition hover:border-ink">
        <div class="flex items-center justify-between gap-2">
          <span class="font-mono text-xs font-semibold text-slate uppercase">Interfaces</span>
          <span class="rounded-full bg-mist px-2.5 py-0.5 font-mono text-xs font-semibold text-ink">{{ data?.contracts.length ?? 0 }}</span>
        </div>
        <h2 class="mt-2.5 text-lg font-bold tracking-tight text-ink group-hover:underline">Contracts</h2>
        <p class="mt-1.5 text-xs leading-relaxed text-slate">
          Detailed wire, rule, and safety specs from <code class="code">contracts/*.md</code>, cross-checked by Go &amp; Python on 2,520+ vectors.
        </p>
        <span class="mt-auto pt-4 text-xs font-semibold text-link">Read contracts →</span>
      </NuxtLink>

      <NuxtLink to="/developers/adr" class="group flex flex-col rounded-xl border border-line bg-white p-5 transition hover:border-ink">
        <div class="flex items-center justify-between gap-2">
          <span class="font-mono text-xs font-semibold text-slate uppercase">Constraints</span>
          <span class="rounded-full bg-mist px-2.5 py-0.5 font-mono text-xs font-semibold text-ink">{{ data?.adrs.length ?? 0 }}</span>
        </div>
        <h2 class="mt-2.5 text-lg font-bold tracking-tight text-ink group-hover:underline">ADRs</h2>
        <p class="mt-1.5 text-xs leading-relaxed text-slate">
          Immutable architectural decisions (<code class="code">ADR-0001</code>–<code class="code">ADR-0017</code>) scoped by component.
        </p>
        <span class="mt-auto pt-4 text-xs font-semibold text-link">Read all ADRs →</span>
      </NuxtLink>

      <NuxtLink to="/developers/rfcs" class="group flex flex-col rounded-xl border border-line bg-white p-5 transition hover:border-ink">
        <div class="flex items-center justify-between gap-2">
          <span class="font-mono text-xs font-semibold text-slate uppercase">Changes</span>
          <span class="rounded-full bg-mist px-2.5 py-0.5 font-mono text-xs font-semibold text-ink">{{ data?.rfcs.length ?? 0 }}</span>
        </div>
        <h2 class="mt-2.5 text-lg font-bold tracking-tight text-ink group-hover:underline">RFCs</h2>
        <p class="mt-1.5 text-xs leading-relaxed text-slate">
          Spec-first change proposals agreed before coding starts. Once shipped, outcomes move into Feature Specs.
        </p>
        <span class="mt-auto pt-4 text-xs font-semibold text-link">View RFCs →</span>
      </NuxtLink>
    </div>

    <section class="mt-10 rounded-xl border border-line bg-paper p-5 sm:p-6" aria-labelledby="workflow-heading">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p class="font-mono text-xs font-semibold text-slate uppercase">Standard Operating Procedure</p>
          <h2 id="workflow-heading" class="mt-0.5 text-lg font-bold tracking-tight text-ink">How every change flows from idea to main</h2>
        </div>
        <div class="flex flex-wrap items-center gap-3 text-xs font-semibold">
          <NuxtLink to="/api" class="text-link hover:underline">OpenAPI Reference →</NuxtLink>
          <a :href="sourceUrl('specs/README.md')" target="_blank" rel="noopener" class="text-link hover:underline">Workflow on GitHub ↗</a>
        </div>
      </div>

      <div class="mt-4 grid gap-3 sm:grid-cols-3">
        <div class="rounded-lg border border-line bg-white p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 1 · Direct PR</p>
          <p class="mt-1 text-sm font-semibold text-ink">Bug fixes &amp; refactors</p>
          <p class="mt-1 text-xs leading-relaxed text-slate">No RFC needed. Add a regression test that fails without the fix and update the Feature Spec if behavior changed.</p>
        </div>
        <div class="rounded-lg border border-line bg-white p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 2 · RFC-First PR</p>
          <p class="mt-1 text-sm font-semibold text-ink">Features, APIs &amp; UI flows</p>
          <p class="mt-1 text-xs leading-relaxed text-slate">Merge RFC (<code class="code">draft → accepted</code>) first. Implement with <code class="code">AC-*</code> tests, update the Feature Spec &amp; German docs, mark RFC <code class="code">implemented</code>.</p>
        </div>
        <div class="rounded-lg border border-line bg-white p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Tier 3 · RFC + ADR</p>
          <p class="mt-1 text-sm font-semibold text-ink">Security, crypto &amp; hot path</p>
          <p class="mt-1 text-xs leading-relaxed text-slate">Adds a new or superseding ADR, explicit threat model, and an independent peer or fresh-context adversarial review.</p>
        </div>
      </div>
    </section>

    <section class="mt-12 border-t border-line pt-8" aria-labelledby="features-heading">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 id="features-heading" class="text-2xl font-bold tracking-tight">Living Feature Specs by Domain</h2>
          <p class="mt-1 text-sm text-slate">Every capability currently implemented in the repository, verified directly against code and contracts.</p>
        </div>
        <NuxtLink to="/developers/features" class="text-sm font-semibold text-link hover:underline">Filter all features →</NuxtLink>
      </div>

      <div v-for="group in featuresByDomain" :key="group.domain" class="mt-8">
        <h3 class="text-sm font-bold tracking-wide text-slate uppercase">{{ group.label }}</h3>
        <ul class="mt-3 grid gap-3 md:grid-cols-2">
          <li v-for="f in group.items" :key="f.path">
            <NuxtLink :to="f.path" class="group flex h-full flex-col rounded-xl border border-line p-4 transition hover:border-ink">
              <div class="flex flex-wrap items-center gap-2">
                <span class="spec-id">{{ f.code }}</span>
                <SpecStatusBadge :status="f.status" />
              </div>
              <span class="mt-2.5 block text-sm font-semibold text-ink group-hover:underline">{{ f.title }}</span>
              <span v-if="f.summary" class="mt-1 block text-xs leading-relaxed text-slate">{{ f.summary }}</span>
            </NuxtLink>
          </li>
        </ul>
      </div>
    </section>

    <section class="mt-14 border-t border-line pt-8" aria-labelledby="adr-heading">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 id="adr-heading" class="text-2xl font-bold tracking-tight">Architecture Decision Records</h2>
          <p class="mt-1 text-sm text-slate">Foundational constraints covering contracts, hot-path latency, WAF safety, auth boundaries, cluster, storage, and releases.</p>
        </div>
        <NuxtLink to="/developers/adr" class="text-sm font-semibold text-link hover:underline">All {{ data?.adrs.length ?? 0 }} ADRs →</NuxtLink>
      </div>

      <ul class="mt-5 grid gap-3 md:grid-cols-2">
        <li v-for="a in (data?.adrs ?? []).slice(0, 6)" :key="a.path">
          <NuxtLink :to="a.path" class="group flex h-full flex-col rounded-xl border border-line p-4 transition hover:border-ink">
            <div class="flex flex-wrap items-center gap-2">
              <span class="spec-id">{{ a.code }}</span>
              <SpecStatusBadge :status="a.status" />
              <span class="rounded bg-paper px-1.5 py-0.5 text-[11px] font-medium text-slate ring-1 ring-line">{{ ADR_SCOPE_LABEL[a.scope] }}</span>
              <span v-if="a.date" class="font-mono text-xs text-slate">{{ formatSpecDate(a.date) }}</span>
            </div>
            <span class="mt-2.5 block text-sm font-semibold text-ink group-hover:underline">{{ a.title }}</span>
            <span v-if="a.summary" class="mt-1 block text-xs leading-relaxed text-slate">{{ a.summary }}</span>
          </NuxtLink>
        </li>
      </ul>
    </section>
  </div>
</template>

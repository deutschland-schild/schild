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
  description: 'Schild Developers Hub: 5-minute CTO evaluation summary, Living Feature Specs, Executable Contracts, ADRs, RFCs, and Roadmap.',
  ogLocale: 'en_US',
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

const liveCount = computed(() => (data.value?.features ?? []).filter(f => f.status === 'live').length)
const partialCount = computed(() => (data.value?.features ?? []).filter(f => f.status === 'partial').length)
const protoCount = computed(() => (data.value?.features ?? []).filter(f => f.status === 'prototype').length)
</script>

<template>
  <div class="max-w-5xl py-8 lg:py-12">
    <p class="kicker">Developers · Architecture &amp; Spec-Driven Engineering</p>
    <h1 class="mt-2 text-3xl font-bold tracking-tight text-balance sm:text-4xl">Build on &amp; evaluate Schild</h1>
    <p class="mt-4 max-w-[70ch] leading-relaxed text-slate">
      The single English engineering source of truth for contributors, AI coding agents, and CTOs evaluating Schild — rendered directly from Git.
      Feature Specs document shipped reality on <code class="code">main</code>, Contracts specify machine-verified wire and rule semantics,
      ADRs lock enduring architectural constraints, and RFCs + Roadmap govern what comes next.
      German operator documentation lives under <NuxtLink to="/doku" class="font-semibold text-link hover:underline">/doku</NuxtLink>.
    </p>

    <div class="mt-5 flex flex-wrap gap-3">
      <NuxtLink to="/developers/roadmap" class="btn-primary !px-4 !py-2.5 !text-sm">Product &amp; Engineering Roadmap →</NuxtLink>
      <NuxtLink to="/api" class="btn-ghost !px-4 !py-2.5 !text-sm">Gateway Agent OpenAPI</NuxtLink>
      <a :href="sourceUrl('contracts/api/integration.openapi.yaml')" target="_blank" rel="noopener" class="btn-ghost !px-4 !py-2.5 !text-sm">Portal Integration OpenAPI ↗</a>
    </div>

    <!-- 5-Minute CTO & Technical Evaluation Summary -->
    <section class="mt-8 rounded-xl border border-line bg-paper p-5 sm:p-6" aria-labelledby="cto-heading">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p class="font-mono text-xs font-semibold text-slate uppercase">5-Minute Evaluation · For CTOs &amp; Architects</p>
          <h2 id="cto-heading" class="mt-0.5 text-lg font-bold tracking-tight text-ink">Production posture, guarantees &amp; governance</h2>
        </div>
        <div class="flex flex-wrap items-center gap-3 text-xs font-semibold">
          <a :href="sourceUrl('SECURITY.md')" target="_blank" rel="noopener" class="text-link hover:underline">SECURITY.md ↗</a>
          <a :href="sourceUrl('LICENSE')" target="_blank" rel="noopener" class="text-link hover:underline">MIT License ↗</a>
          <NuxtLink to="/doku/konzept/05-governance-und-traegerschaft" class="text-link hover:underline">Governance (DE) →</NuxtLink>
        </div>
      </div>

      <div class="mt-4 grid gap-3 sm:grid-cols-2">
        <div class="rounded-lg border border-line bg-white p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Maturity &amp; Release Posture</p>
          <p class="mt-1.5 text-xs leading-relaxed text-slate">
            Standalone <code class="code">schild</code> Gateway is in <strong>Alpha</strong> ({{ liveCount }} live, {{ partialCount }} partial features; latest alpha receives security fixes per <code class="code">SECURITY.md</code>).
            Lab &amp; Relay ({{ protoCount }} prototype) run in the test lab only and are <strong>not compiled into released gateway binaries</strong>.
          </p>
        </div>
        <div class="rounded-lg border border-line bg-white p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Hot Path, Resilience &amp; HA</p>
          <p class="mt-1.5 text-xs leading-relaxed text-slate">
            <code class="code">~0.4 ms</code> clean GET overhead (<NuxtLink to="/developers/adr/0002-no-sync-storage-in-hot-path" class="text-link hover:underline">ADR-0002</NuxtLink>), zero sync SQLite on requests, bounded WAF &amp; fail-closed <code class="code">503</code> / <code class="code">ECONNREFUSED</code>-only proxy fail-open (<NuxtLink to="/developers/adr/0003-bounded-waf-and-fail-closed" class="text-link hover:underline">ADR-0003</NuxtLink>), storeless 2–16 node mTLS cluster (<NuxtLink to="/developers/adr/0010-storeless-p2p-cluster" class="text-link hover:underline">ADR-0010</NuxtLink>), single static <code class="code">CGO_ENABLED=0</code> binary (<NuxtLink to="/developers/adr/0015-static-single-binary-and-embedded-ui" class="text-link hover:underline">ADR-0015</NuxtLink>).
          </p>
        </div>
        <div class="rounded-lg border border-line bg-white p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Privacy &amp; GDPR (DSGVO)</p>
          <p class="mt-1.5 text-xs leading-relaxed text-slate">
            100% self-hosted with <strong>zero outbound telemetry</strong> and no third-party CAPTCHA (<NuxtLink to="/developers/adr/0017-stateless-browser-check-without-third-parties" class="text-link hover:underline">ADR-0017</NuxtLink>) — no DPA/AVV with Schild needed. 14-day default IP retention, Art. 17 erasure, and operator audit log (<NuxtLink to="/developers/adr/0008-operator-boundary-data-minimization" class="text-link hover:underline">ADR-0008</NuxtLink>).
          </p>
        </div>
        <div class="rounded-lg border border-line bg-white p-4">
          <p class="font-mono text-xs font-semibold text-slate uppercase">Integration, Supply Chain &amp; Governance</p>
          <p class="mt-1.5 text-xs leading-relaxed text-slate">
            MIT-licensed, CI-only cosign-signed releases &amp; SBOMs (<NuxtLink to="/developers/adr/0012-release-build-hardening" class="text-link hover:underline">ADR-0012</NuxtLink>), dedicated <NuxtLink to="/developers/features/integration-api" class="text-link hover:underline">Portal Integration API</NuxtLink> for hosters/agencies (<NuxtLink to="/developers/adr/0009-single-tenant-gateway-portal-api" class="text-link hover:underline">ADR-0009</NuxtLink>), and <NuxtLink to="/api" class="text-link hover:underline">Agent API</NuxtLink> for automation. Small core team transitioning to a non-profit fiscal host.
          </p>
        </div>
      </div>
    </section>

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
          Immutable architectural decisions (<code class="code">ADR-0001+</code>) scoped by component.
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
          <a :href="sourceUrl('CONTRIBUTING.md')" target="_blank" rel="noopener" class="text-link hover:underline">CONTRIBUTING.md ↗</a>
          <a :href="sourceUrl('DEVELOPMENT.md')" target="_blank" rel="noopener" class="text-link hover:underline">DEVELOPMENT.md ↗</a>
          <a :href="sourceUrl('specs/README.md')" target="_blank" rel="noopener" class="text-link hover:underline">specs/README.md ↗</a>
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

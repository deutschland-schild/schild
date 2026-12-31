<script setup lang="ts">
import { REPO_URL } from '~/utils/release'
import { FEATURE_DOMAIN_SHORT, FEATURE_DOMAINS, type FeatureDomain } from '~/utils/specs'

// Static English engineering layout for /developers.
useHead({ htmlAttrs: { lang: 'en' } })
useSeoMeta({ ogLocale: 'en_US' })

const navOpen = useState('dev-nav-open', () => false)
const searchOpen = useState('dev-search-open', () => false)
const route = useRoute()
const { public: { dashboardPreview } } = useRuntimeConfig()

type NavGroup = 'features' | 'contracts' | 'adr' | 'rfcs'
const normPath = (p: string) => p.replace(/\/$/, '') || '/'
const isActive = (path: string) => normPath(route.path) === normPath(path)
const isSection = (prefix: string) => normPath(route.path).startsWith(prefix)

function activeGroupFor(path: string): NavGroup | null {
  const p = normPath(path)
  if (p.startsWith('/developers/features')) return 'features'
  if (p.startsWith('/developers/contracts')) return 'contracts'
  if (p.startsWith('/developers/adr')) return 'adr'
  if (p.startsWith('/developers/rfcs')) return 'rfcs'
  return null
}

// Keep sidebar calm: all 4 groups start collapsed on /developers; only the active section auto-expands.
const openGroups = ref<Record<NavGroup, boolean>>({
  features: activeGroupFor(route.path) === 'features',
  contracts: activeGroupFor(route.path) === 'contracts',
  adr: activeGroupFor(route.path) === 'adr',
  rfcs: activeGroupFor(route.path) === 'rfcs',
})

watch(() => route.fullPath, () => {
  navOpen.value = false
  const g = activeGroupFor(route.path)
  if (g) openGroups.value[g] = true
})
onKeyStroke('Escape', () => (navOpen.value = false))

function toggleGroup(group: NavGroup) {
  openGroups.value[group] = !openGroups.value[group]
}

const { data: navData } = await useAsyncData('dev-nav', async () => {
  const [features, contracts, adrs, rfcs] = await Promise.all([
    queryCollection('features').select('code', 'title', 'domain', 'status', 'path').order('code', 'ASC').all(),
    queryCollection('contracts').select('slug', 'title', 'path').order('path', 'ASC').all(),
    queryCollection('adr').select('code', 'title', 'status', 'path').order('code', 'ASC').all(),
    queryCollection('rfcs').select('code', 'title', 'status', 'path').order('code', 'ASC').all(),
  ])
  return { features, contracts, adrs, rfcs }
})

const featuresByDomain = computed(() => {
  const grouped: Record<FeatureDomain, typeof navData.value.features> = {
    core: [],
    protection: [],
    platform: [],
  }
  for (const f of navData.value?.features ?? []) {
    grouped[f.domain as FeatureDomain]?.push(f)
  }
  return FEATURE_DOMAINS
    .map(domain => ({ domain, label: FEATURE_DOMAIN_SHORT[domain], items: grouped[domain] }))
    .filter(g => g.items.length > 0)
})

const header = ref<HTMLElement>()
useResizeObserver(header, ([entry]) => {
  const h = Math.ceil(entry!.borderBoxSize?.[0]?.blockSize ?? entry!.contentRect.height)
  document.documentElement.style.setProperty('--doku-header', `${h}px`)
  document.documentElement.style.scrollPaddingTop = `${h + 16}px`
})
onBeforeUnmount(() => {
  document.documentElement.style.removeProperty('--doku-header')
  document.documentElement.style.scrollPaddingTop = ''
})
</script>

<template>
  <div lang="en" class="flex min-h-screen flex-col bg-white" :class="{ 'developer-home': isActive('/developers') }">
    <a href="#content" class="skip-link">Skip to content</a>

    <header ref="header" class="sticky top-0 z-40 border-b border-line bg-white/95 backdrop-blur">
      <div class="dev-shell mx-auto flex h-14 max-w-[90rem] items-center gap-3 px-4 sm:px-6 lg:px-8">
        <button
          class="-ml-2 rounded-lg p-2 text-ink lg:hidden"
          :aria-expanded="navOpen"
          aria-controls="dev-drawer"
          aria-label="Toggle navigation"
          @click="navOpen = !navOpen"
        >
          <svg class="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
        </button>
        <NuxtLink to="/developers" class="flex min-w-0 items-center gap-2.5" aria-label="Developers Overview">
          <BrandMark class="size-7 shrink-0" />
          <span class="truncate text-sm font-bold tracking-tight text-ink max-sm:hidden">Deutschland-Schild</span>
          <span class="h-4 w-px bg-line max-sm:hidden" aria-hidden="true" />
          <span class="truncate text-sm font-semibold text-slate">Developers</span>
        </NuxtLink>

        <nav class="ml-auto flex shrink-0 items-center gap-1 whitespace-nowrap sm:gap-1.5" aria-label="Developer links">
          <NuxtLink v-if="!isActive('/developers')" to="/developers" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist max-md:hidden">Overview</NuxtLink>
          <NuxtLink to="/developers/features" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist" :class="{ 'bg-mist': isSection('/developers/features') || isSection('/developers/contracts') }">Reference</NuxtLink>
          <NuxtLink to="/developers/adr" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist max-sm:hidden" :class="{ 'bg-mist': isSection('/developers/adr') }">ADRs</NuxtLink>
          <NuxtLink to="/developers/roadmap" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist max-sm:hidden" :class="{ 'bg-mist': isActive('/developers/roadmap') || isSection('/developers/rfcs') }">Roadmap</NuxtLink>
          <a
            v-if="dashboardPreview"
            href="/preview/"
            target="_blank"
            rel="noopener"
            class="rounded-lg bg-signal-tint px-2.5 py-1.5 text-sm font-semibold text-signal-deep hover:opacity-90 max-sm:hidden"
          >
            Gateway UX ↗
          </a>
          <a
            v-if="dashboardPreview"
            href="/preview/lab/"
            target="_blank"
            rel="noopener"
            class="rounded-lg bg-signal-tint px-2.5 py-1.5 text-sm font-semibold text-signal-deep hover:opacity-90"
          >
            Lab UX ↗
          </a>
          <span class="mx-1 h-4 w-px bg-line max-md:hidden" aria-hidden="true" />
          <NuxtLink to="/api" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-slate hover:bg-mist hover:text-ink max-md:hidden">API</NuxtLink>
          <NuxtLink to="/doku" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-slate hover:bg-mist hover:text-ink max-xl:hidden">Docs (DE)</NuxtLink>
          <a :href="REPO_URL" target="_blank" rel="noopener" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-slate hover:bg-mist hover:text-ink max-lg:hidden">GitHub ↗</a>
          <button
            type="button"
            class="ml-1 flex items-center gap-2 rounded-lg border border-line bg-paper px-2.5 py-1.5 text-xs font-medium text-slate transition hover:border-ink hover:text-ink"
            aria-label="Search developer docs"
            @click="searchOpen = true"
          >
            <svg class="size-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
            <span class="max-sm:hidden">Search</span>
            <kbd class="rounded border border-line bg-white px-1 font-mono text-[10px] text-slate max-sm:hidden">⌘K</kbd>
          </button>
        </nav>
      </div>
    </header>

    <div class="flex w-full flex-1" :class="{ 'mx-auto max-w-[90rem] gap-10 px-4 sm:px-6 lg:px-8': !isActive('/developers') }">
      <aside v-if="!isActive('/developers')" class="hidden w-64 shrink-0 lg:block">
        <nav class="sticky top-[var(--doku-header,3.5rem)] h-[calc(100vh-var(--doku-header,3.5rem))] overflow-y-auto overscroll-contain py-7 pr-3 text-sm" aria-label="Developers navigation">
          <div class="space-y-0.5">
            <NuxtLink
              to="/developers"
              class="block rounded-md px-2.5 py-1.5 font-semibold transition"
              :class="isActive('/developers') ? 'bg-mist text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
            >
              Overview
            </NuxtLink>
            <NuxtLink
              to="/developers/roadmap"
              class="block rounded-md px-2.5 py-1.5 font-semibold transition"
              :class="isActive('/developers/roadmap') ? 'bg-mist text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
            >
              Roadmap
            </NuxtLink>
            <NuxtLink
              to="/api"
              class="block rounded-md px-2.5 py-1.5 font-semibold text-slate transition hover:bg-mist hover:text-ink"
            >
              API Reference (OpenAPI) →
            </NuxtLink>
          </div>

          <div class="mt-5 border-t border-line pt-4">
            <p class="px-2.5 text-[11px] font-semibold tracking-wide text-slate/80 uppercase">Reference</p>

            <!-- Collapsible Feature Specs -->
            <div class="mt-2">
              <div class="flex items-center justify-between rounded-md px-2.5 py-1.5 hover:bg-mist">
                <NuxtLink to="/developers/features" class="text-xs font-semibold text-ink hover:underline">
                  Features <span class="font-mono text-slate">({{ navData?.features.length ?? 0 }})</span>
                </NuxtLink>
                <button
                  type="button"
                  class="rounded p-0.5 text-slate hover:text-ink"
                  :aria-expanded="openGroups.features"
                  aria-label="Toggle Features list"
                  @click="toggleGroup('features')"
                >
                  <svg class="size-3.5 transition-transform" :class="openGroups.features ? 'rotate-90' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg>
                </button>
              </div>
              <div v-if="openGroups.features" class="mt-1 pl-2">
                <div v-for="group in featuresByDomain" :key="group.domain" class="mt-2 first:mt-0">
                  <p class="px-2 text-[11px] font-semibold tracking-wide text-slate/80 uppercase">{{ group.label }}</p>
                  <ul class="mt-1 space-y-0.5">
                    <li v-for="f in group.items" :key="f.path">
                      <NuxtLink
                        :to="f.path"
                        class="block rounded-md px-2 py-1.5 leading-snug transition"
                        :class="isActive(f.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                        :aria-current="isActive(f.path) ? 'page' : undefined"
                      >
                        <span class="spec-id">{{ f.code }}</span>
                        <span class="mt-0.5 block text-xs leading-snug">{{ f.title }}</span>
                      </NuxtLink>
                    </li>
                  </ul>
                </div>
              </div>
            </div>

            <!-- Collapsible Contracts -->
            <div class="mt-1">
              <div class="flex items-center justify-between rounded-md px-2.5 py-1.5 hover:bg-mist">
                <NuxtLink to="/developers/contracts" class="text-xs font-semibold text-ink hover:underline">
                  Contracts <span class="font-mono text-slate">({{ navData?.contracts.length ?? 0 }})</span>
                </NuxtLink>
                <button
                  type="button"
                  class="rounded p-0.5 text-slate hover:text-ink"
                  :aria-expanded="openGroups.contracts"
                  aria-label="Toggle Contracts list"
                  @click="toggleGroup('contracts')"
                >
                  <svg class="size-3.5 transition-transform" :class="openGroups.contracts ? 'rotate-90' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg>
                </button>
              </div>
              <ul v-if="openGroups.contracts" class="mt-1 space-y-0.5 pl-2">
                <li v-for="c in navData?.contracts ?? []" :key="c.path">
                  <NuxtLink
                    :to="c.path"
                    class="block rounded-md px-2 py-1 leading-snug transition"
                    :class="isActive(c.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                    :aria-current="isActive(c.path) ? 'page' : undefined"
                  >
                    <span class="font-mono text-[11px]">{{ c.slug }}.md</span>
                  </NuxtLink>
                </li>
              </ul>
            </div>
          </div>

          <div class="mt-5 border-t border-line pt-4">
            <p class="px-2.5 text-[11px] font-semibold tracking-wide text-slate/80 uppercase">Decisions &amp; Changes</p>

            <!-- Collapsible ADRs -->
            <div class="mt-2">
              <div class="flex items-center justify-between rounded-md px-2.5 py-1.5 hover:bg-mist">
                <NuxtLink to="/developers/adr" class="text-xs font-semibold text-ink hover:underline">
                  ADRs <span class="font-mono text-slate">({{ navData?.adrs.length ?? 0 }})</span>
                </NuxtLink>
                <button
                  type="button"
                  class="rounded p-0.5 text-slate hover:text-ink"
                  :aria-expanded="openGroups.adr"
                  aria-label="Toggle ADRs list"
                  @click="toggleGroup('adr')"
                >
                  <svg class="size-3.5 transition-transform" :class="openGroups.adr ? 'rotate-90' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg>
                </button>
              </div>
              <ul v-if="openGroups.adr" class="mt-1 space-y-0.5 pl-2">
                <li v-for="a in navData?.adrs ?? []" :key="a.path">
                  <NuxtLink
                    :to="a.path"
                    class="block rounded-md px-2 py-1.5 leading-snug transition"
                    :class="isActive(a.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                    :aria-current="isActive(a.path) ? 'page' : undefined"
                  >
                    <span class="spec-id">{{ a.code }}</span>
                    <span class="mt-0.5 block text-xs leading-snug">{{ a.title }}</span>
                  </NuxtLink>
                </li>
              </ul>
            </div>

            <!-- Collapsible RFCs -->
            <div class="mt-1">
              <div class="flex items-center justify-between rounded-md px-2.5 py-1.5 hover:bg-mist">
                <NuxtLink to="/developers/rfcs" class="text-xs font-semibold text-ink hover:underline">
                  RFCs <span class="font-mono text-slate">({{ navData?.rfcs.length ?? 0 }})</span>
                </NuxtLink>
                <button
                  type="button"
                  class="rounded p-0.5 text-slate hover:text-ink"
                  :aria-expanded="openGroups.rfcs"
                  aria-label="Toggle RFCs list"
                  @click="toggleGroup('rfcs')"
                >
                  <svg class="size-3.5 transition-transform" :class="openGroups.rfcs ? 'rotate-90' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg>
                </button>
              </div>
              <ul v-if="openGroups.rfcs" class="mt-1 space-y-0.5 pl-2">
                <li v-for="r in navData?.rfcs ?? []" :key="r.path">
                  <NuxtLink
                    :to="r.path"
                    class="block rounded-md px-2 py-1.5 leading-snug transition"
                    :class="isActive(r.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                    :aria-current="isActive(r.path) ? 'page' : undefined"
                  >
                    <span class="spec-id">{{ r.code }}</span>
                    <span class="mt-0.5 block text-xs leading-snug">{{ r.title }}</span>
                  </NuxtLink>
                </li>
              </ul>
            </div>
          </div>

          <div class="mt-6 border-t border-line pt-4 px-2.5 text-xs text-slate space-y-1.5">
            <p v-if="dashboardPreview"><a href="/preview/" target="_blank" rel="noopener" class="font-semibold text-signal-deep hover:underline">Gateway UX Preview ↗</a></p>
            <p v-if="dashboardPreview"><a href="/preview/lab/" target="_blank" rel="noopener" class="font-semibold text-signal-deep hover:underline">Lab Fleet UX Preview ↗</a></p>
            <p><NuxtLink to="/doku" class="hover:text-ink hover:underline">User Docs (German) →</NuxtLink></p>
            <p><a :href="REPO_URL" target="_blank" rel="noopener" class="hover:text-ink hover:underline">GitHub Repository ↗</a></p>
          </div>
        </nav>
      </aside>

      <main id="content" class="min-w-0 flex-1" tabindex="-1">
        <slot />
      </main>
    </div>

    <!-- Mobile navigation drawer -->
    <Teleport to="body">
      <div v-if="navOpen" id="dev-drawer" class="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Developers navigation">
        <div class="fixed inset-0 bg-ink/40" @click="navOpen = false" />
        <nav class="relative flex w-80 max-w-[85vw] flex-col overflow-y-auto bg-white p-5 text-sm shadow-xl">
          <div class="flex items-center justify-between border-b border-line pb-3">
            <span class="font-bold text-ink">Developers</span>
            <button class="rounded-lg p-1.5 text-slate hover:bg-mist hover:text-ink" aria-label="Close navigation" @click="navOpen = false">✕</button>
          </div>
          <NuxtLink to="/developers" class="mt-4 rounded-md px-2.5 py-1.5 font-semibold" :class="isActive('/developers') ? 'bg-mist text-ink' : 'text-slate'">Overview</NuxtLink>
          <NuxtLink to="/developers/roadmap" class="mt-1 rounded-md px-2.5 py-1.5 font-semibold" :class="isActive('/developers/roadmap') ? 'bg-mist text-ink' : 'text-slate'">Roadmap</NuxtLink>
          <NuxtLink to="/api" class="mt-1 rounded-md px-2.5 py-1.5 font-semibold text-slate">API Reference (OpenAPI) →</NuxtLink>

          <div class="mt-4 border-t border-line pt-3">
            <button type="button" class="flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-xs font-semibold text-ink uppercase" @click="toggleGroup('features')">
              <span>Features ({{ navData?.features.length ?? 0 }})</span>
              <span>{{ openGroups.features ? '−' : '+' }}</span>
            </button>
            <div v-if="openGroups.features" class="mt-1 pl-2">
              <NuxtLink to="/developers/features" class="block rounded-md px-2 py-1 text-xs font-semibold text-link">All features →</NuxtLink>
              <div v-for="group in featuresByDomain" :key="group.domain" class="mt-2">
                <p class="px-2 text-[11px] font-semibold text-slate/80 uppercase">{{ group.label }}</p>
                <ul class="mt-1 space-y-0.5">
                  <li v-for="f in group.items" :key="f.path">
                    <NuxtLink :to="f.path" class="block rounded-md px-2 py-1.5" :class="isActive(f.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                      <span class="spec-id">{{ f.code }}</span>
                      <span class="mt-0.5 block text-xs leading-snug">{{ f.title }}</span>
                    </NuxtLink>
                  </li>
                </ul>
              </div>
            </div>

            <button type="button" class="mt-1 flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-xs font-semibold text-ink uppercase" @click="toggleGroup('contracts')">
              <span>Contracts ({{ navData?.contracts.length ?? 0 }})</span>
              <span>{{ openGroups.contracts ? '−' : '+' }}</span>
            </button>
            <ul v-if="openGroups.contracts" class="mt-1 space-y-0.5 pl-2">
              <li><NuxtLink to="/developers/contracts" class="block rounded-md px-2 py-1 text-xs font-semibold text-link">All contracts →</NuxtLink></li>
              <li v-for="c in navData?.contracts ?? []" :key="c.path">
                <NuxtLink :to="c.path" class="block rounded-md px-2 py-1 font-mono text-xs" :class="isActive(c.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">{{ c.slug }}.md</NuxtLink>
              </li>
            </ul>

            <button type="button" class="mt-1 flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-xs font-semibold text-ink uppercase" @click="toggleGroup('adr')">
              <span>ADRs ({{ navData?.adrs.length ?? 0 }})</span>
              <span>{{ openGroups.adr ? '−' : '+' }}</span>
            </button>
            <ul v-if="openGroups.adr" class="mt-1 space-y-0.5 pl-2">
              <li><NuxtLink to="/developers/adr" class="block rounded-md px-2 py-1 text-xs font-semibold text-link">All ADRs →</NuxtLink></li>
              <li v-for="a in navData?.adrs ?? []" :key="a.path">
                <NuxtLink :to="a.path" class="block rounded-md px-2 py-1.5" :class="isActive(a.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                  <span class="spec-id">{{ a.code }}</span>
                  <span class="mt-0.5 block text-xs leading-snug">{{ a.title }}</span>
                </NuxtLink>
              </li>
            </ul>

            <button type="button" class="mt-1 flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-xs font-semibold text-ink uppercase" @click="toggleGroup('rfcs')">
              <span>RFCs ({{ navData?.rfcs.length ?? 0 }})</span>
              <span>{{ openGroups.rfcs ? '−' : '+' }}</span>
            </button>
            <ul v-if="openGroups.rfcs" class="mt-1 space-y-0.5 pl-2">
              <li><NuxtLink to="/developers/rfcs" class="block rounded-md px-2 py-1 text-xs font-semibold text-link">All RFCs →</NuxtLink></li>
              <li v-for="r in navData?.rfcs ?? []" :key="r.path">
                <NuxtLink :to="r.path" class="block rounded-md px-2 py-1.5" :class="isActive(r.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                  <span class="spec-id">{{ r.code }}</span>
                  <span class="mt-0.5 block text-xs leading-snug">{{ r.title }}</span>
                </NuxtLink>
              </li>
            </ul>
          </div>

          <div class="mt-6 border-t border-line pt-4 px-2.5 text-xs text-slate space-y-1.5">
            <p v-if="dashboardPreview"><a href="/preview/" target="_blank" rel="noopener" class="font-semibold text-signal-deep hover:underline">Gateway UX Preview ↗</a></p>
            <p v-if="dashboardPreview"><a href="/preview/lab/" target="_blank" rel="noopener" class="font-semibold text-signal-deep hover:underline">Lab Fleet UX Preview ↗</a></p>
            <p><NuxtLink to="/doku" class="hover:text-ink hover:underline">User Docs (German) →</NuxtLink></p>
            <p><a :href="REPO_URL" target="_blank" rel="noopener" class="hover:text-ink hover:underline">GitHub Repository ↗</a></p>
          </div>
        </nav>
      </div>
    </Teleport>

    <DevSearch v-model="searchOpen" />

    <footer class="border-t border-line bg-paper py-6 text-xs text-slate">
      <div class="dev-shell mx-auto flex max-w-[90rem] flex-wrap items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        <p>Rendered statically from <code class="code">specs/</code> and <code class="code">contracts/</code> on <code class="code">main</code>.</p>
        <p class="flex items-center gap-4">
          <NuxtLink to="/doku" class="hover:text-ink hover:underline">User Docs (DE)</NuxtLink>
          <NuxtLink to="/api" class="hover:text-ink hover:underline">API</NuxtLink>
          <NuxtLink to="/" class="hover:text-ink hover:underline">Website</NuxtLink>
        </p>
      </div>
    </footer>
  </div>
</template>

<style>
.developer-home .dev-shell {
  width:100%;
  max-width:80rem;
  margin-inline:auto;
  padding-inline:clamp(16px,4vw,56px);
}
</style>

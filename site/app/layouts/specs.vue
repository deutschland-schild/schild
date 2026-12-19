<script setup lang="ts">
import { REPO_URL } from '~/utils/release'
import { FEATURE_DOMAIN_SHORT, FEATURE_DOMAINS, type FeatureDomain } from '~/utils/specs'

// Static English engineering layout for /specs/{features,adr,rfcs}.
const navOpen = useState('specs-nav-open', () => false)
const route = useRoute()
const { public: { dashboardPreview } } = useRuntimeConfig()
watch(() => route.fullPath, () => (navOpen.value = false))
onKeyStroke('Escape', () => (navOpen.value = false))

const { data: navData } = await useAsyncData('specs-nav', async () => {
  const [features, adrs, rfcs] = await Promise.all([
    queryCollection('features').select('code', 'title', 'domain', 'status', 'path').order('code', 'ASC').all(),
    queryCollection('adr').select('code', 'title', 'status', 'path').order('code', 'ASC').all(),
    queryCollection('rfcs').select('code', 'title', 'status', 'path').order('code', 'ASC').all(),
  ])
  return { features, adrs, rfcs }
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

const normPath = (p: string) => p.replace(/\/$/, '') || '/'
const isActive = (path: string) => normPath(route.path) === normPath(path)
const isSection = (prefix: string) => normPath(route.path).startsWith(prefix)
</script>

<template>
  <div lang="en" class="flex min-h-screen flex-col bg-white">
    <a href="#content" class="skip-link">Skip to content</a>

    <header ref="header" class="sticky top-0 z-40 border-b border-line bg-white/95 backdrop-blur">
      <div class="mx-auto flex h-14 max-w-[90rem] items-center gap-3 px-4 sm:px-6 lg:px-8">
        <button
          class="-ml-2 rounded-lg p-2 text-ink lg:hidden"
          :aria-expanded="navOpen"
          aria-controls="specs-drawer"
          aria-label="Toggle navigation"
          @click="navOpen = !navOpen"
        >
          <svg class="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
        </button>
        <NuxtLink to="/specs" class="flex min-w-0 items-center gap-2.5" aria-label="Engineering Specs Overview">
          <BrandMark class="size-7 shrink-0" />
          <span class="truncate text-sm font-bold tracking-tight text-ink max-sm:hidden">Deutschland-Schild</span>
          <span class="h-4 w-px bg-line max-sm:hidden" aria-hidden="true" />
          <span class="truncate text-sm font-semibold text-slate">Engineering Specs</span>
        </NuxtLink>
        <nav class="ml-auto flex shrink-0 items-center gap-1 whitespace-nowrap sm:gap-1.5 max-sm:-mr-2" aria-label="Engineering links">
          <NuxtLink to="/specs" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist max-sm:hidden" :class="{ 'bg-mist': isActive('/specs') }">Overview</NuxtLink>
          <NuxtLink to="/specs/features" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist" :class="{ 'bg-mist': isSection('/specs/features') }">Features</NuxtLink>
          <NuxtLink to="/specs/adr" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist" :class="{ 'bg-mist': isSection('/specs/adr') }">ADRs</NuxtLink>
          <NuxtLink to="/specs/rfcs" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist" :class="{ 'bg-mist': isSection('/specs/rfcs') }">RFCs</NuxtLink>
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
          <NuxtLink to="/doku" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-slate hover:bg-mist hover:text-ink max-lg:hidden">Docs (DE)</NuxtLink>
          <a :href="REPO_URL" target="_blank" rel="noopener" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-slate hover:bg-mist hover:text-ink max-sm:hidden">GitHub ↗</a>
        </nav>
      </div>
    </header>

    <div class="mx-auto flex w-full max-w-[90rem] flex-1 gap-10 px-4 sm:px-6 lg:px-8">
      <aside class="hidden w-64 shrink-0 lg:block">
        <nav class="sticky top-[var(--doku-header,3.5rem)] h-[calc(100vh-var(--doku-header,3.5rem))] overflow-y-auto overscroll-contain py-8 pr-3 text-sm" aria-label="Specifications navigation">
          <div>
            <NuxtLink
              to="/specs"
              class="block rounded-md px-2.5 py-1.5 font-semibold transition"
              :class="isActive('/specs') ? 'bg-mist text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
            >
              Overview
            </NuxtLink>
          </div>

          <div class="mt-6">
            <NuxtLink to="/specs/features" class="block px-2.5 text-xs font-semibold tracking-wide text-slate uppercase hover:text-ink">
              Feature Specs ({{ navData?.features.length ?? 0 }})
            </NuxtLink>
            <div v-for="group in featuresByDomain" :key="group.domain" class="mt-3">
              <p class="px-2.5 text-[11px] font-semibold tracking-wide text-slate/80 uppercase">{{ group.label }}</p>
              <ul class="mt-1 space-y-0.5">
                <li v-for="f in group.items" :key="f.path">
                  <NuxtLink
                    :to="f.path"
                    class="block rounded-md px-2.5 py-1.5 leading-snug transition"
                    :class="isActive(f.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                    :aria-current="isActive(f.path) ? 'page' : undefined"
                  >
                    <span class="spec-id">{{ f.code }}</span>
                    <span class="mt-1 block text-xs leading-snug">{{ f.title }}</span>
                  </NuxtLink>
                </li>
              </ul>
            </div>
          </div>

          <div class="mt-6 border-t border-line pt-5">
            <NuxtLink to="/specs/adr" class="block px-2.5 text-xs font-semibold tracking-wide text-slate uppercase hover:text-ink">
              ADRs ({{ navData?.adrs.length ?? 0 }})
            </NuxtLink>
            <ul class="mt-2 space-y-0.5">
              <li v-for="a in navData?.adrs ?? []" :key="a.path">
                <NuxtLink
                  :to="a.path"
                  class="block rounded-md px-2.5 py-1.5 leading-snug transition"
                  :class="isActive(a.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                  :aria-current="isActive(a.path) ? 'page' : undefined"
                >
                  <span class="spec-id">{{ a.code }}</span>
                  <span class="mt-1 block text-xs leading-snug">{{ a.title }}</span>
                </NuxtLink>
              </li>
            </ul>
          </div>

          <div class="mt-6 border-t border-line pt-5">
            <NuxtLink to="/specs/rfcs" class="block px-2.5 text-xs font-semibold tracking-wide text-slate uppercase hover:text-ink">
              RFCs ({{ navData?.rfcs.length ?? 0 }})
            </NuxtLink>
            <ul class="mt-2 space-y-0.5">
              <li v-for="r in navData?.rfcs ?? []" :key="r.path">
                <NuxtLink
                  :to="r.path"
                  class="block rounded-md px-2.5 py-1.5 leading-snug transition"
                  :class="isActive(r.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                  :aria-current="isActive(r.path) ? 'page' : undefined"
                >
                  <span class="spec-id">{{ r.code }}</span>
                  <span class="mt-1 block text-xs leading-snug">{{ r.title }}</span>
                </NuxtLink>
              </li>
            </ul>
          </div>

          <div class="mt-8 border-t border-line pt-4 px-2.5 text-xs text-slate space-y-1.5">
            <p v-if="dashboardPreview"><a href="/preview/" target="_blank" rel="noopener" class="font-semibold text-signal-deep hover:underline">Gateway UX Preview ↗</a></p>
            <p v-if="dashboardPreview"><a href="/preview/lab/" target="_blank" rel="noopener" class="font-semibold text-signal-deep hover:underline">Lab Fleet UX Preview ↗</a></p>
            <p><NuxtLink to="/api" class="hover:text-ink hover:underline">Gateway Agent OpenAPI →</NuxtLink></p>
            <p><NuxtLink to="/doku" class="hover:text-ink hover:underline">User Docs (German) →</NuxtLink></p>
          </div>
        </nav>
      </aside>

      <main id="content" class="min-w-0 flex-1" tabindex="-1">
        <slot />
      </main>
    </div>

    <!-- Mobile navigation drawer -->
    <Teleport to="body">
      <div v-if="navOpen" id="specs-drawer" class="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Specifications navigation">
        <div class="fixed inset-0 bg-ink/40" @click="navOpen = false" />
        <nav class="relative flex w-80 max-w-[85vw] flex-col overflow-y-auto bg-white p-5 text-sm shadow-xl">
          <div class="flex items-center justify-between border-b border-line pb-3">
            <span class="font-bold text-ink">Engineering Specs</span>
            <button class="rounded-lg p-1.5 text-slate hover:bg-mist hover:text-ink" aria-label="Close navigation" @click="navOpen = false">✕</button>
          </div>
          <NuxtLink to="/specs" class="mt-4 rounded-md px-2.5 py-1.5 font-semibold" :class="isActive('/specs') ? 'bg-mist text-ink' : 'text-slate'">Overview</NuxtLink>

          <NuxtLink to="/specs/features" class="mt-5 px-2.5 text-xs font-semibold tracking-wide text-slate uppercase">
            Feature Specs ({{ navData?.features.length ?? 0 }})
          </NuxtLink>
          <div v-for="group in featuresByDomain" :key="group.domain" class="mt-2.5">
            <p class="px-2.5 text-[11px] font-semibold tracking-wide text-slate/80 uppercase">{{ group.label }}</p>
            <ul class="mt-1 space-y-0.5">
              <li v-for="f in group.items" :key="f.path">
                <NuxtLink :to="f.path" class="block rounded-md px-2.5 py-1.5" :class="isActive(f.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                  <span class="spec-id">{{ f.code }}</span>
                  <span class="mt-1 block text-xs leading-snug">{{ f.title }}</span>
                </NuxtLink>
              </li>
            </ul>
          </div>

          <NuxtLink to="/specs/adr" class="mt-5 border-t border-line pt-4 px-2.5 text-xs font-semibold tracking-wide text-slate uppercase">
            ADRs ({{ navData?.adrs.length ?? 0 }})
          </NuxtLink>
          <ul class="mt-1.5 space-y-0.5">
            <li v-for="a in navData?.adrs ?? []" :key="a.path">
              <NuxtLink :to="a.path" class="block rounded-md px-2.5 py-1.5" :class="isActive(a.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                <span class="spec-id">{{ a.code }}</span>
                <span class="mt-1 block text-xs leading-snug">{{ a.title }}</span>
              </NuxtLink>
            </li>
          </ul>

          <NuxtLink to="/specs/rfcs" class="mt-5 border-t border-line pt-4 px-2.5 text-xs font-semibold tracking-wide text-slate uppercase">
            RFCs ({{ navData?.rfcs.length ?? 0 }})
          </NuxtLink>
          <ul class="mt-1.5 space-y-0.5">
            <li v-for="r in navData?.rfcs ?? []" :key="r.path">
              <NuxtLink :to="r.path" class="block rounded-md px-2.5 py-1.5" :class="isActive(r.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                <span class="spec-id">{{ r.code }}</span>
                <span class="mt-1 block text-xs leading-snug">{{ r.title }}</span>
              </NuxtLink>
            </li>
          </ul>
        </nav>
      </div>
    </Teleport>

    <footer class="border-t border-line bg-paper py-6 text-xs text-slate">
      <div class="mx-auto flex max-w-[90rem] flex-wrap items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        <p>Rendered statically from <code class="code">specs/{features,adr,rfcs}</code> in Git (not indexed by search engines).</p>
        <p class="flex items-center gap-4">
          <NuxtLink to="/doku" class="hover:text-ink hover:underline">User Docs (DE)</NuxtLink>
          <NuxtLink to="/api" class="hover:text-ink hover:underline">API</NuxtLink>
          <NuxtLink to="/" class="hover:text-ink hover:underline">Website</NuxtLink>
        </p>
      </div>
    </footer>
  </div>
</template>

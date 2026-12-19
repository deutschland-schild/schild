<script setup lang="ts">
import { REPO_URL } from '~/utils/release'

// Static English engineering layout for /specs and /specs/adr.
const navOpen = useState('specs-nav-open', () => false)
const route = useRoute()
watch(() => route.fullPath, () => (navOpen.value = false))
onKeyStroke('Escape', () => (navOpen.value = false))

const { data: navData } = await useAsyncData('specs-nav', async () => {
  const [specs, adrs] = await Promise.all([
    queryCollection('specs').select('code', 'title', 'status', 'path').order('code', 'ASC').all(),
    queryCollection('adr').select('code', 'title', 'status', 'path').order('code', 'ASC').all(),
  ])
  return { specs, adrs }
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

const isActive = (path: string) => route.path.replace(/\/$/, '') === path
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
        <nav class="ml-auto flex shrink-0 items-center gap-1 whitespace-nowrap sm:gap-2 max-sm:-mr-2" aria-label="Engineering links">
          <NuxtLink to="/specs" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist" :class="{ 'bg-mist': isActive('/specs') }">Specs</NuxtLink>
          <NuxtLink to="/specs/adr" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist" :class="{ 'bg-mist': route.path.startsWith('/specs/adr') }">ADRs</NuxtLink>
          <NuxtLink to="/api" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist max-sm:hidden">API</NuxtLink>
          <NuxtLink to="/doku" class="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-ink hover:bg-mist max-md:hidden">Docs (DE)</NuxtLink>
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
            <p class="px-2.5 text-xs font-semibold tracking-wide text-slate uppercase">Feature Specs</p>
            <ul class="mt-2 space-y-1">
              <li v-for="s in navData?.specs ?? []" :key="s.path">
                <NuxtLink
                  :to="s.path"
                  class="block rounded-md px-2.5 py-2 leading-snug transition"
                  :class="isActive(s.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                  :aria-current="isActive(s.path) ? 'page' : undefined"
                >
                  <span class="spec-id">{{ s.code }}</span>
                  <span class="mt-1 block text-xs leading-snug">{{ s.title }}</span>
                </NuxtLink>
              </li>
            </ul>
          </div>

          <div class="mt-6">
            <NuxtLink to="/specs/adr" class="block px-2.5 text-xs font-semibold tracking-wide text-slate uppercase hover:text-ink">
              Architecture Decisions (ADRs)
            </NuxtLink>
            <ul class="mt-2 space-y-1">
              <li v-for="a in navData?.adrs ?? []" :key="a.path">
                <NuxtLink
                  :to="a.path"
                  class="block rounded-md px-2.5 py-2 leading-snug transition"
                  :class="isActive(a.path) ? 'bg-mist font-semibold text-ink' : 'text-slate hover:bg-mist hover:text-ink'"
                  :aria-current="isActive(a.path) ? 'page' : undefined"
                >
                  <span class="spec-id">{{ a.code }}</span>
                  <span class="mt-1 block text-xs leading-snug">{{ a.title }}</span>
                </NuxtLink>
              </li>
            </ul>
          </div>

          <div class="mt-8 border-t border-line pt-4 px-2.5 text-xs text-slate space-y-1.5">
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
          <p class="mt-5 px-2.5 text-xs font-semibold tracking-wide text-slate uppercase">Feature Specs</p>
          <ul class="mt-1.5 space-y-1">
            <li v-for="s in navData?.specs ?? []" :key="s.path">
              <NuxtLink :to="s.path" class="block rounded-md px-2.5 py-2" :class="isActive(s.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                <span class="spec-id">{{ s.code }}</span>
                <span class="mt-1 block text-xs leading-snug">{{ s.title }}</span>
              </NuxtLink>
            </li>
          </ul>
          <p class="mt-5 px-2.5 text-xs font-semibold tracking-wide text-slate uppercase">ADRs</p>
          <ul class="mt-1.5 space-y-1">
            <li v-for="a in navData?.adrs ?? []" :key="a.path">
              <NuxtLink :to="a.path" class="block rounded-md px-2.5 py-2" :class="isActive(a.path) ? 'bg-mist font-semibold text-ink' : 'text-slate'">
                <span class="spec-id">{{ a.code }}</span>
                <span class="mt-1 block text-xs leading-snug">{{ a.title }}</span>
              </NuxtLink>
            </li>
          </ul>
        </nav>
      </div>
    </Teleport>

    <footer class="border-t border-line bg-paper py-6 text-xs text-slate">
      <div class="mx-auto flex max-w-[90rem] flex-wrap items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        <p>Rendered statically from <code class="code">specs/</code> and <code class="code">docs/adr/</code> in Git (not indexed by search engines).</p>
        <p class="flex items-center gap-4">
          <NuxtLink to="/doku" class="hover:text-ink hover:underline">User Docs (DE)</NuxtLink>
          <NuxtLink to="/api" class="hover:text-ink hover:underline">API</NuxtLink>
          <NuxtLink to="/" class="hover:text-ink hover:underline">Website</NuxtLink>
        </p>
      </div>
    </footer>
  </div>
</template>

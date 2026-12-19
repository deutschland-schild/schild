<script setup lang="ts">
import { API_SPECS, scalarConfiguration, type ApiSpecId } from '~/utils/scalar'

// Interactive OpenAPI 3.1 reference for the bundled gateway APIs, rendered with Scalar (bundled, loaded on mount).
definePageMeta({ layout: 'api' })
useHead({ title: 'Gateway APIs – Deutschland-Schild' })
useSeoMeta({ description: 'OpenAPI-Referenz der Schild Gateway APIs: Agent-API für Automatisierung und Portal Integration API für Hoster und Agenturen.' })

const route = useRoute()
const router = useRouter()

const activeSpecId = computed<ApiSpecId>(() => (route.query.spec === 'integration' ? 'integration' : 'agent'))
const activeSpec = computed(() => API_SPECS.find(s => s.id === activeSpecId.value) ?? API_SPECS[0])

const host = ref<HTMLElement>()
const loading = ref(true)
const failed = ref(false)
let createRef: ((el: HTMLElement, cfg: any) => { destroy: () => void }) | null = null
let instance: { destroy: () => void } | null = null

async function mountSpec(url: string) {
  loading.value = true
  failed.value = false
  instance?.destroy()
  instance = null
  if (host.value) host.value.innerHTML = ''
  try {
    if (!createRef) {
      const [{ createApiReference }] = await Promise.all([
        import('@scalar/api-reference'),
        import('@scalar/api-reference/style.css'),
      ])
      createRef = createApiReference
    }
    if (host.value) instance = createRef(host.value, scalarConfiguration(url))
  }
  catch (error) {
    console.error(error)
    failed.value = true
  }
  finally {
    loading.value = false
  }
}

function selectSpec(id: ApiSpecId) {
  if (id === activeSpecId.value) return
  router.replace({ query: id === 'agent' ? {} : { spec: id } })
}

onMounted(() => mountSpec(activeSpec.value.url))
watch(activeSpecId, () => {
  if (import.meta.client) mountSpec(activeSpec.value.url)
})
onBeforeUnmount(() => {
  instance?.destroy()
  instance = null
})
</script>

<template>
  <div class="api-reference">
    <div class="sticky top-14 z-30 border-b border-line bg-paper/95 backdrop-blur">
      <div class="flex flex-wrap items-center gap-2 px-5 py-2 xl:pr-[60px]">
        <div class="flex items-center gap-1.5" role="tablist" aria-label="Gateway OpenAPI specifications">
          <button
            v-for="spec in API_SPECS"
            :key="spec.id"
            type="button"
            role="tab"
            :aria-selected="activeSpecId === spec.id"
            class="rounded-full px-3 py-1 text-xs font-semibold transition"
            :class="activeSpecId === spec.id ? 'bg-ink text-white' : 'border border-line bg-white text-slate hover:border-ink hover:text-ink'"
            @click="selectSpec(spec.id)"
          >
            {{ spec.label }}
          </button>
        </div>
        <span class="text-xs text-slate max-md:hidden">{{ activeSpec.subtitle }}</span>
      </div>
    </div>

    <p v-if="loading" class="mx-auto max-w-[90rem] px-4 py-10 text-sm text-slate sm:px-6 lg:px-8" role="status">API-Referenz wird geladen …</p>
    <p v-if="failed" class="mx-auto max-w-[90rem] px-4 py-10 text-sm text-ink sm:px-6 lg:px-8" role="alert">
      Die Referenz konnte nicht geladen werden. Lade die Seite neu oder öffne die
      <a :href="activeSpec.url" class="font-semibold text-link hover:underline">OpenAPI-Datei</a> direkt.
    </p>
    <div ref="host" />
  </div>
</template>

<style>
/* The language picker in the introduction stands without an example next to it; every example has its own picker. */
.api-reference .scalar-reference-intro-clients {
  display: none;
}
/* Scalar has no option for its "Powered by Scalar" link in the sidebar footer; the page links nowhere outside. */
.api-reference div:has(> a[href*="utm_source=powered-by"]) {
  display: none;
}
/* Scalar focuses the section a link jumps to; the site's focus ring (main.css) would frame the whole section. */
.api-reference [tabindex="-1"]:focus-visible {
  outline: none;
  box-shadow: none;
}
/* Scalar's modern layout assumes a full page; here its sidebar sticks below the 3.5rem header + 2.75rem spec bar. */
.api-reference .scalar-app {
  --scalar-custom-header-height: 6.25rem;
}
</style>

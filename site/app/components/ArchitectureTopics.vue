<script setup lang="ts">
import { ArrowUpRight, ChevronDown } from 'lucide-vue-next'
import { explain } from '~/utils/architectureExamples'

const props = defineProps<{
  links: Record<string, string>
  route?: { path: string, rate: string, block: boolean }
  initialTopic?: string
  methods: string
}>()
const open = ref(props.initialTopic ? props.links[props.initialTopic] ?? '' : '')
const lines = computed(() => {
  const route = props.route
  if (route && open.value === '/developers/features/behaviour-and-rate-limits') {
    return [
      props.methods + ' ' + route.path,
      'Schild counts matching requests from the same client.',
      route.block
        ? 'The gateway applies the ' + route.rate + ' limit immediately, without a learning period.'
        : 'The default is observation only. The gateway counts requests against ' + route.rate + ' without blocking on this rule.',
    ]
  }
  return open.value ? explain(open.value) : []
})
async function toggle(url: string, event: MouseEvent) {
  const button = event.currentTarget as HTMLElement
  open.value = open.value === url ? '' : url
  await nextTick()
  const item = button.parentElement
  const panel = item?.closest('aside')
  if (item && panel && item.getBoundingClientRect().bottom > panel.getBoundingClientRect().bottom) {
    panel.scrollTop += item.getBoundingClientRect().top - panel.getBoundingClientRect().top - 12
  }
}
</script>

<template>
  <h3 class="mb-2 mt-5 text-sm font-bold">How it works</h3>
  <ul class="divide-y divide-mist-line border-t border-mist-line">
    <li v-for="(url, label) in links" :key="url">
      <button class="flex w-full cursor-pointer items-center justify-between gap-2 py-3 text-left text-sm font-semibold hover:text-signal-deep"
        :aria-expanded="open === url" @click="toggle(url, $event)">
        {{ label }} <ChevronDown class="size-4 text-signal-deep" :class="{ 'rotate-180': open === url }" />
      </button>
      <div v-if="open === url" class="mb-3 rounded-xl bg-mist p-3 text-sm [overflow-wrap:anywhere]">
        <template v-if="url.startsWith('https:')">
          <code class="mb-2 block text-xs">{{ lines[0] }}{{ lines[1] }}</code>
          {{ lines[2] }}
        </template>
        <ol v-else class="space-y-2">
          <li v-for="(line, i) of lines" :key="i" class="flex gap-2">
            <span class="grid size-5 shrink-0 place-items-center rounded-full bg-white text-xs font-semibold text-signal-deep">{{ i+1 }}</span>
            <span>{{ line }}</span>
          </li>
        </ol>
        <a :href="url" target="_blank" rel="noopener" class="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-signal-deep hover:underline">
          Open {{ url.startsWith('https:') ? 'source' : url.startsWith('/api') ? 'API reference' : 'full document' }} in new tab <ArrowUpRight class="size-4" />
        </a>
      </div>
    </li>
  </ul>
</template>

<script setup lang="ts">
const props = defineProps<{ toc: readonly { id: string, text: string }[] }>()
const article = ref<HTMLElement>()
const active = ref('')
const links = ref<HTMLElement>()

function updateSection() {
  const offset = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--doku-header')) || 56
  const bottom = window.scrollY > 0 && window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 2
  let id = ''
  for (const link of props.toc) {
    const heading = document.getElementById(link.id)
    if (!heading || !article.value?.contains(heading)) continue
    if (!bottom && heading.getBoundingClientRect().top > offset + 96) break
    id = link.id
  }
  active.value = id
}
onMounted(updateSection)
useEventListener('scroll', updateSection, { passive: true })
useResizeObserver(article, updateSection)
watch(active, async () => {
  await nextTick()
  const list = links.value
  const item = list?.querySelector<HTMLElement>('[aria-current]')
  if (!list || !item) return
  const y = item.offsetTop - list.scrollTop
  if (y < 0 || y + item.offsetHeight > list.clientHeight) list.scrollTop = item.offsetTop - 12
})
function jump(event: Event) {
  const id = (event.target as HTMLSelectElement).value
  if (id) window.location.hash = id
}
</script>

<template>
  <div class="reader">
    <div v-if="toc.length" class="jump xl:hidden">
      <select aria-label="On this page" :value="active" @change="jump">
        <option value="" disabled>On this page</option>
        <option v-for="link in toc" :key="link.id" :value="link.id">{{ link.text }}</option>
      </select>
    </div>
    <article ref="article" class="min-w-0 flex-1">
      <slot />
    </article>
    <aside v-if="toc.length" class="hidden w-56 shrink-0 xl:block">
      <nav class="outline-nav" aria-label="On this page">
        <p class="mb-3 text-sm font-bold text-ink">On this page</p>
        <div ref="links" class="relative overflow-y-auto overscroll-contain">
          <a v-for="link in toc" :key="link.id" :href="'#' + link.id"
            :aria-current="active === link.id ? 'location' : undefined">{{ link.text }}</a>
        </div>
      </nav>
    </aside>
  </div>
</template>

<style scoped>
.reader { padding-block:2rem; }
.jump { position:sticky; top:var(--doku-header,56px); background:white; padding:10px 0; z-index:10; margin:-24px 0 12px; }
.jump select { width:100%; padding:10px; font-size:14px; font-weight:600; background:var(--color-mist); border-radius:10px; }
.outline-nav { position:sticky; top:calc(var(--doku-header,56px) + 32px); }
.outline-nav div { max-height:calc(100dvh - var(--doku-header,56px) - 100px); }
.outline-nav a { display:block; font-size:14px; line-height:1.45; color:var(--color-slate); padding:8px 12px; border-left:2px solid var(--color-mist-line); overflow-wrap:anywhere; }
.outline-nav a:hover { color:var(--color-ink); }
.outline-nav a[aria-current] { color:var(--color-signal-deep); border-color:currentColor; background:var(--color-signal-tint); border-radius:0 8px 8px 0; font-weight:600; }
.reader :deep(.doku-prose) { overflow-wrap:anywhere; font-size:1rem; }
.reader :deep(.doku-prose :is(h2,h3,h4) > a) { color:var(--color-ink); text-decoration:none; font-weight:inherit; }
.reader :deep(.doku-prose :is(h2,h3,h4) > a:hover) { color:var(--color-signal-deep); }
.reader :deep(.doku-prose :not(pre) > code.whitespace-nowrap) { white-space:normal; overflow-wrap:anywhere; }
.reader :deep(.doku-prose h2) { margin-top:2.25rem; padding-top:1.5rem; font-size:1.35rem; }
.reader :deep(.doku-prose h1 + h2) { margin-top:1.25rem; }
@media (min-width:80rem) {
  .reader { display:flex; gap:2.5rem; padding-block:2.5rem; }
  .reader :deep(.doku-prose :is(h2,h3,h4)) { scroll-margin-top:8px; }
}
</style>

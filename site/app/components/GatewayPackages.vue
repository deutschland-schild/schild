<script setup lang="ts">
import { ArrowLeft, ArrowUpRight, ChevronRight, Folder, Package, Search } from 'lucide-vue-next'
import packages from '#build/gateway-packages'
import moduleInterfaces from '#build/module-interfaces'
import { packageNotes } from '~/utils/packageNotes'
import { sourceUrl } from '~/utils/release'

const props = defineProps<{ initial: string }>()
const emit = defineEmits<{ close: [] }>()
const index = new Map(packages.map(item => [item.path, item]))
const stack = ref([props.initial])
const path = computed(() => stack.value.at(-1)!)
const selected = computed(() => index.get(path.value))
const query = ref('')
const list = ref<HTMLElement>()
const detail = ref<HTMLElement>()
const parent = (name: string) => name.split('/').slice(0, -1).join('/')
const folder = computed(() => selected.value ? parent(path.value) : path.value)
const children = (name: string) => packages.filter(item => item.path.startsWith(name + '/'))
const callers = computed(() => packages.filter(item => item.imports.includes(path.value)).map(item => item.path))
const results = computed(() => {
  const filter = query.value.trim().toLowerCase().replace(/^gateway\//, '')
  if (filter) return packages.filter(item => (item.path + ' ' + (packageNotes[item.path] ?? '')).toLowerCase().includes(filter)).map(item => item.path)
  const prefix = folder.value ? folder.value + '/' : ''
  const paths = packages.filter(item => item.path.startsWith(prefix))
    .map(item => prefix + item.path.slice(prefix.length).split('/')[0])
  return [...new Set(paths)]
})
function open(name: string) {
  query.value = ''
  if (name !== path.value) stack.value.push(name)
}
watch([folder,query], () => { if (list.value) list.value.scrollTop = 0 })
watch(path, () => { if (detail.value) detail.value.scrollTop = 0 })
</script>

<template>
  <div class="browser">
    <nav aria-label="Package path">
      <button aria-label="Back one package" @click="stack.length > 1 ? stack.pop() : emit('close')"><ArrowLeft /></button>
      <button @click="open('')">gateway</button>
      <template v-for="(segment,i) in path.split('/')" :key="i">
        <ChevronRight v-if="segment" />
        <button v-if="segment" @click="open(path.split('/').slice(0,i+1).join('/'))">{{ segment }}</button>
      </template>
    </nav>
    <div class="directory">
      <label>
        <Search />
        <input v-model="query" type="search" aria-label="Search packages" :placeholder="'Search ' + packages.length + ' packages'" @keydown.enter="results[0] && open(results[0])">
      </label>
      <div ref="list" class="entries">
        <button v-if="folder && !query" @click="open(parent(folder))"><ArrowLeft /> All packages</button>
        <button v-for="name in results" :key="name" :aria-current="path === name ? 'true' : undefined" @click="open(name)">
          <Package v-if="index.has(name)" /><Folder v-else />
          {{ query ? name : name.split('/').at(-1) }}
          <small v-if="children(name).length">{{ children(name).length }} nested</small>
          <ChevronRight v-else class="ml-auto" />
        </button>
        <p v-if="!results.length">No matching packages.</p>
      </div>
    </div>
    <article ref="detail" aria-live="polite">
      <template v-if="selected">
        <p class="kicker">Go package</p>
        <h2>{{ path }}</h2>
        <p>{{ packageNotes[path] }}</p>
        <div v-for="group in [
          { title: 'Nested packages', paths: children(path).map(item => item.path) },
          { title: 'Imports', paths: selected.imports },
          { title: 'Imported by', paths: callers },
        ]" :key="group.title">
          <template v-if="group.paths.length">
            <h3>{{ group.title }}</h3>
            <div class="links">
              <button v-for="name in group.paths" :key="name" @click="open(name)">{{ name }}</button>
            </div>
          </template>
        </div>
        <details :key="path">
          <summary>Source files ({{ selected.files.length }})</summary>
          <a v-for="file in selected.files" :key="file" :href="sourceUrl('gateway/' + path + '/' + file)" target="_blank" rel="noopener">
            {{ file }} <ArrowUpRight />
          </a>
        </details>
        <p class="note">Imports cover packages of the gateway across platforms. Test files are excluded. Source files open on GitHub in a new tab.</p>
      </template>
      <template v-else>
        <p class="kicker">Gateway internals</p>
        <h2>{{ path || 'Explore the Go packages' }}</h2>
        <p>{{ path ? 'Choose a package to see its role, imports and source files.' : 'Start with the gate to follow an HTTP request, or explore the packages that connect the gateway to its dashboard and peers.' }}</p>
        <div v-if="path" class="links mt-5">
          <button v-for="item in children(path)" :key="item.path" @click="open(item.path)">{{ item.path }}</button>
        </div>
        <template v-else>
          <button v-for="[name,title] in [['feature/hot_path/internal/request_path','Follow a request'],['feature/behaviour/internal/behaviour_engine','Explore rate limits and presets'],['feature/dashboard','Find the APIs'],['feature/cluster','See how gateways synchronize'],['caddyplugin','Build a custom Caddy with xcaddy']]" :key="name" class="start" @click="open(name)">
            {{ title }} <ChevronRight />
          </button>
          <h3 class="interfaces">What a module can do</h3>
          <p>Every feature is a module with a factory and a service. Each interface below is one more thing a module can do, with the moment it is called and a module that has it.</p>
          <details v-for="group in moduleInterfaces" :key="group.title">
            <summary>{{ group.title }} ({{ group.interfaces.length }})</summary>
            <dl>
              <template v-for="item in group.interfaces" :key="item.name + item.on">
                <dt><code>{{ item.name }}</code> <small>on the {{ item.on }}</small></dt>
                <dd>
                  <template v-for="(part,i) in item.text.split('`')" :key="i"><code v-if="i % 2">{{ part }}</code><template v-else>{{ part }}</template></template>.
                  <button @click="open('feature/' + item.example)">{{ item.example }} <ChevronRight /></button>
                </dd>
              </template>
            </dl>
          </details>
          <a :href="sourceUrl('gateway/ARCHITECTURE.md')" target="_blank" rel="noopener">Read the whole architecture <ArrowUpRight /></a>
        </template>
      </template>
    </article>
  </div>
</template>

<style scoped>
.browser { display:grid; grid-template-columns: minmax(0, 34%) minmax(0, 1fr); grid-template-rows:auto minmax(0,1fr); gap:18px 5%; min-height:0; }
nav,button,label,a { display:flex; align-items:center; gap:9px; }
nav { grid-column:1/-1; flex-wrap:wrap; font-weight:600; }
button,summary { cursor:pointer; }
svg { flex:none; width:16px; height:16px; }
.directory { display:grid; grid-template-rows:auto minmax(0,1fr); min-height:0; }
label { background:white; padding:11px 14px; border-radius:10px; }
input { min-width:0; width:100%; }
.entries,article { overflow:auto; overscroll-behavior:contain; padding-right:8px; }
.entries button,.start,a { width:100%; padding:11px 8px; border-bottom:1px solid #d3deeb; font-size:14px; font-weight:600; }
.entries button[aria-current],button:hover,a:hover { color:var(--accent); }
.entries button[aria-current] { background:white; }
small,.start svg { margin-left:auto; }
small,.note { color:var(--color-slate); font-size:12px; }
article { padding-block:6px; }
h2 { font-size:clamp(22px,3cqw,38px); line-height:1.15; font-weight:750; letter-spacing:-.04em; margin:10px 0 16px; overflow-wrap:anywhere; }
p { max-width: 60ch; line-height:1.6; margin-bottom:16px; }
h3,summary { font-size:14px; font-weight:650; margin:18px 0 8px; }
.links { display:flex; flex-wrap:wrap; gap:6px; }
.links button { font-size:13px; font-weight:550; border-radius:8px; padding:6px 10px; background:white; }
.note { margin-top:16px; }
.interfaces { margin-top:28px; }
dt { margin-top:14px; font-size:14px; font-weight:600; overflow-wrap:anywhere; }
dd { max-width:60ch; font-size:14px; line-height:1.6; }
dd button { display:inline-flex; gap:2px; font-weight:600; color:var(--accent); }
@container (max-width: 760px) {
  .browser { grid-template-columns:100%; grid-template-rows:auto 190px minmax(0,1fr); gap:12px; }
  nav { font-size:13px; gap:4px; }
  article { border-top:1px solid #cdd9e7; padding-top:14px; }
}
</style>

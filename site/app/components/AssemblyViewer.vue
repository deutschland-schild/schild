<script setup lang="ts">
import { Box, Layers, Minus, Plus, RotateCcw } from 'lucide-vue-next'
import type { assembly } from '~/utils/assembly'

const props = defineProps<{ names: string[], selected: number, highlight: number }>()
const emit = defineEmits<{ select: [index: number], hover: [index: number] }>()
const canvas = ref<HTMLCanvasElement>()
const failed = ref(false)
const spread = ref(.7)
const yaw = ref(.97)
const pitch = ref(.46)
const zoom = ref(1)
let model: ReturnType<typeof assembly> | undefined
let frame = 0
function redraw() {
  if (frame || !model) return
  frame = requestAnimationFrame(() => {
    frame = 0
    model?.draw(props.names, props.highlight < 0 ? props.selected : props.highlight, spread.value, yaw.value, pitch.value, zoom.value)
  })
}
onMounted(async () => {
  try {
    const { assembly } = await import('~/utils/assembly')
    if (!canvas.value) return
    model = assembly(canvas.value)
    redraw()
  }
  catch { failed.value = true }
})
onBeforeUnmount(() => {
  cancelAnimationFrame(frame)
  model?.dispose()
})
useResizeObserver(canvas,redraw)
watch([props,spread,yaw,pitch,zoom],redraw)
function reset() {
  yaw.value = .97
  pitch.value = .46
  zoom.value = 1
  spread.value = .7
}
function scale(delta: number) {
  zoom.value = Math.max(.65, Math.min(1.75, zoom.value + delta))
}
let start: { x: number, y: number, yaw: number, pitch: number } | undefined
function down(e: PointerEvent) {
  if (!e.isPrimary || e.button !== 0) return
  canvas.value?.setPointerCapture(e.pointerId)
  start = { x: e.clientX, y: e.clientY, yaw: yaw.value, pitch: pitch.value }
}
function move(e: PointerEvent) {
  if (!e.isPrimary) return
  if (!start) {
    emit('hover', model?.pick(e.clientX,e.clientY) ?? -1)
    return
  }
  yaw.value = start.yaw - (e.clientX-start.x)*.009
  pitch.value = Math.max(-1.35,Math.min(1.35,start.pitch+(e.clientY-start.y)*.009))
}
function up(e: PointerEvent) {
  if (!start || !e.isPrimary) return
  if (Math.hypot(e.clientX-start.x,e.clientY-start.y)<5) {
    const id = model?.pick(e.clientX,e.clientY)
    if (id !== undefined) emit('select',id)
  }
  start = undefined
  emit('hover',-1)
}
</script>

<template>
  <div v-if="failed" class="absolute inset-0 flex flex-wrap content-center justify-center gap-3 p-5">
    <button v-for="(name,i) in names" :key="name" class="rounded-xl bg-white p-3 shadow-sm" @click="emit('select',i)">{{ name }}</button>
  </div>
  <template v-else>
    <canvas ref="canvas" class="absolute inset-0 size-full cursor-grab active:cursor-grabbing" aria-hidden="true"
      @pointerdown="down" @pointermove="move" @pointerup="up" @pointercancel="start = undefined" @pointerleave="emit('hover',-1)"
      @wheel="e => { if (e.ctrlKey || document.fullscreenElement) { e.preventDefault(); scale(e.deltaY > 0 ? -.1 : .1) } }" />
    <div class="tools floating">
      <button aria-label="Zoom in" @click="scale(.15)"><Plus /></button>
      <button aria-label="Zoom out" @click="scale(-.15)"><Minus /></button>
      <button aria-label="Reset camera" @click="reset"><RotateCcw /></button>
    </div>
    <div class="slider floating">
      <Box /><input v-model.number="spread" aria-label="Layer spacing" type="range" min="0" max="1" step=".01"><Layers />
      <button @click="spread = spread ? 0 : .7">{{ spread ? 'Assemble' : 'Separate' }}</button>
    </div>
    <div class="hint">{{ highlight >= 0 ? names[highlight] : 'Drag to rotate · Select a layer to explore' }}</div>
  </template>
</template>

<style scoped>
canvas { touch-action: none; }
.floating { display: flex; align-items: center; position:absolute; border: 1px solid #dce1ea; background:white; border-radius:14px; padding:4px; box-shadow:0 4px 12px #24364e08; }
.tools { right: 12px; top:50%; transform:translateY(-50%); flex-direction:column; }
button { cursor:pointer; padding:8px; border-radius:9px; }
button:hover,.slider button { background:#f0f1ff; color:var(--accent); }
svg { width:17px; height:17px; }
.slider { bottom:36px; left:50%; transform:translateX(-50%); gap:12px; padding-left:14px; font-size:12px; font-weight:650; }
input { accent-color:var(--accent); width:clamp(78px,24cqw,180px); }
.hint { position:absolute; inset:auto 0 11px; text-align:center; font-size:12px; color:#54627a; pointer-events:none; }
@container (max-width: 430px) {
  .tools { right:4px; padding:1px; }
  button { padding:6px; }
  .slider { gap:8px; }
}
</style>

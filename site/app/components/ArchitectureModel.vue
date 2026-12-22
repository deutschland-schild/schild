<script setup lang="ts">
import type { Part } from '~/utils/architecture'

defineProps<{ icon: Part['icon'], active: boolean, name?: string }>()
</script>

<template>
  <span class="machine" :class="{ active }" aria-hidden="true">
    <BrandMark v-if="icon === 'shield'" class="drawing" shield="var(--color-signal)" />
    <svg v-else-if="icon === 'advisory'" class="drawing" viewBox="0 0 80 80" stroke-linejoin="round" stroke="#253f60" stroke-width="1.5">
      <g v-for="i in 3" :key="i" :transform="'translate(0 '+(3-i)*13+')'">
        <path d="M5 22 40 4 75 22 40 40Z" :fill="i === 3 ? '#c1fadc' : '#f6faff'" />
        <path d="M5 22 40 40V48L5 30Z" fill="#d7e4f2" />
        <path d="M75 22 40 40V48L75 30Z" fill="#779bbc" />
      </g>
      <path d="M25 21 38 27 56 18" fill="none" stroke="#0b873b" stroke-width="4" />
    </svg>
    <svg v-else-if="icon === 'app'" class="drawing" viewBox="0 0 80 80" stroke="#213e60" stroke-width="1.6" stroke-linejoin="round">
      <path d="M5 22 60 4 72 10V57L17 76 5 69Z" fill="#9db6d2" />
      <path d="M17 28 72 10V57L17 76Z" :fill="active ? '#bbf7d0' : 'white'" />
      <path d="M17 37 72 19M17 28 5 22" />
      <text transform="translate(45 56) skewY(-18)" fill="#173451" text-anchor="middle" stroke="none" font-size="21" font-weight="800">{{ name?.slice(0, 2) }}</text>
    </svg>
    <template v-else-if="icon === 'peers'">
      <IsoIcon v-for="i in 3" :key="i" type="website" standalone class="peer" />
    </template>
    <IsoIcon v-else :type="icon" standalone class="drawing" :state="active ? 'active' : 'normal'" />
  </span>
</template>

<style scoped>
.machine { position: absolute; inset: 0; pointer-events: none; }
.drawing, .peer { position:absolute; }
.drawing { width:82%; height:82%; left:9%; bottom:22%; }
.peer { width:47%; height:47%; left:27%; bottom:54%; }
.peer:nth-child(2) { left:4%; bottom:25%; }
.peer:nth-child(3) { left:49%; bottom:25%; }
</style>

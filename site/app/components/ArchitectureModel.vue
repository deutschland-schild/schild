<script setup lang="ts">
import type { Part } from '~/utils/architecture'

defineProps<{ icon: Part['icon'], active: boolean, name?: string }>()
</script>

<template>
  <span class="machine" :class="{ active }" aria-hidden="true">
    <span class="plinth">
      <span class="surface" />
      <span class="front" />
      <span class="side" />
    </span>
    <svg v-if="icon === 'website'" class="tower" viewBox="0 0 112 112">
      <g v-for="i in 3" :key="i" :transform="'translate(0 '+(3-i)*17+')'" stroke="#223b59" stroke-width="1.4" stroke-linejoin="round">
        <path d="M14 24 56 3 98 24 56 45Z" fill="#fff" />
        <path d="M14 24 56 45V60L14 39Z" :fill="active ? '#bbf7d0' : '#e1ebf8'" />
        <path d="M98 24 56 45V60L98 39Z" :fill="active ? '#6eda9c' : '#a6bdd8'" />
        <path d="M21 34 39 43" stroke-width="3" stroke-linecap="round" />
        <circle cx="47" cy="48" r="2" fill="#00ce70" stroke="none" />
        <path d="M84 38 92 34M84 42 92 38" />
      </g>
      <path d="M71 49Q84 47 95 35V55Q95 74 79 87Q64 83 64 66V49Z" fill="#0b873b" stroke="#153956" stroke-width="2" />
      <path d="M71 65 78 70 88 51" fill="none" stroke="white" stroke-width="4" />
    </svg>
    <BrandMark v-else-if="icon === 'shield'" class="drawing" shield="var(--color-signal)" />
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
/* Orthographic projection. Keep the platform and camera fixed as selection changes. */
.plinth {
  position: absolute;
  width: 60%;
  height: 60%;
  left: 20%;
  top: 19%;
  transform-style: preserve-3d;
  transform: rotateX(60deg) rotateZ(45deg);
}
.plinth span { position: absolute; inset: 0; border: 1px solid #718aa6; }
.surface {
  background: linear-gradient(135deg, #f8fcff, #fff);
  outline: 1px solid #c9daeb;
  outline-offset: -5px;
}
.active .surface { background: #d3ffe6; outline-color: #0f873b; box-shadow: 0 0 0 3px #0f873b, 0 0 0 9px #0f873b20; }
.front { transform-origin: bottom; transform: rotateX(90deg) scaleY(.17); background: linear-gradient(#e0ebf9, #aec4dc); }
.side { transform-origin: right; transform: rotateY(-90deg) scaleX(.17); background: #92aece; }
.side::before { content: ''; position: absolute; inset: 30% 35%; background: white; }
.machine::before {
  content: '';
  position: absolute;
  inset: 32% 20% 8%;
  transform: scaleY(.5) rotate(45deg);
  box-shadow: 0 0 10px 4px #16365738;
}
.drawing, .tower, .peer { position: absolute; filter: drop-shadow(0 3px 2px #0a1a3326); }
.drawing { width: 64%; height: 64%; left: 18%; bottom: 40%; }
.tower { width: 86%; left: 7%; bottom: 31%; }
.peer { width: 39%; height: 39%; left: 31%; bottom: 62%; }
.peer:nth-child(3) { left: 12%; bottom: 41%; }
.peer:nth-child(4) { left: 49%; bottom: 41%; }
</style>

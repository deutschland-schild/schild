<script setup lang="ts">
import type { IntrospectedSetting } from '@/api/settings-introspection'
import { computed } from 'vue'
import { siteLines } from '@/lib/caddyfile-sites'

/** What the Caddyfile of one gateway says about its websites and Caddy. */
const props = defineProps<{ settings: IntrospectedSetting[], gateway: string }>()
const lines = computed(() => siteLines(props.settings, props.gateway))
</script>

<template>
  <div class="bg-muted/50 py-2 font-mono text-[13px] leading-6" data-testid="site-settings">
    <p
      v-for="(l, i) in lines"
      :key="i"
      class="pr-3 [overflow-wrap:anywhere]"
      :class="[l.quiet ? 'text-muted-foreground' : '', i && !l.depth && l.text !== '}' ? 'mt-4' : '', !l.depth && !l.quiet ? 'font-semibold' : '']"
      :style="{ paddingLeft: `${1 + l.depth * 1.25}rem` }"
    >
      {{ l.text }}
    </p>
  </div>
</template>

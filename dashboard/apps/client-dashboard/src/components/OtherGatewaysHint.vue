<script setup lang="ts">
import { computed } from 'vue'
import { useGroupStatus } from '@/api/group'
import { useSettingsIntrospection } from '@/api/settings-introspection'
import { hasModule } from '@/lib/modules'
import { otherGatewaysHint } from '@/lib/settings-introspection'

/**
 * Below a control: the gateways of the cluster on which a change has no effect, because their Caddyfile sets
 * the value (RFC-0182). `settings` are the paths in the block schild, each with a name when there are several.
 * The other gateways are asked only while the configuration of one differs.
 */
const props = defineProps<{ settings: { path: string, name?: string }[] }>()
const group = useGroupStatus()
const q = useSettingsIntrospection(() => hasModule('settings_introspection') && !!group.data.value?.config?.differing?.length)
const hints = computed(() => props.settings.flatMap(({ path, name }) => {
  const text = otherGatewaysHint(q.data.value, path)
  return text ? [{ path, text: name ? `${name}: ${text}` : text }] : []
}))
</script>

<template>
  <ul v-if="hints.length" class="space-y-0.5 text-xs text-muted-foreground" data-testid="other-gateways-hint">
    <li v-for="h in hints" :key="h.path">
      {{ h.text }}
    </li>
  </ul>
</template>

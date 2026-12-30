<script setup lang="ts">
import type { ModuleName } from '@/lib/modules'
import { EmptyState } from '@schild/ui'
import { PackageX } from '@lucide/vue'
import { MODULES } from '@/lib/modules'

/** In place of the page or card of a module that this build does not have (lib/modules.ts). */
defineProps<{ module: ModuleName }>()
</script>

<template>
  <EmptyState
    :icon="PackageX"
    :title="`${MODULES[module]}: nicht in diesem Build`"
    :description="`Diesem Schild fehlt das Modul „${module}“. Früher gespeicherte Einstellungen dazu haben gerade keine Wirkung. Ändern kannst du sie erst wieder mit einem Build, der das Modul enthält.`"
    :data-testid="`missing-module-${module}`"
  />
</template>

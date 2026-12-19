<script setup lang="ts">
import { SPEC_STATUS_LABEL, type AnySpecStatus } from '~/utils/specs'

defineProps<{ status: AnySpecStatus }>()

const CLASSES: Record<AnySpecStatus, string> = {
  live: 'bg-signal-tint text-signal-deep',
  implemented: 'bg-signal-tint text-signal-deep',
  accepted: 'bg-ink text-white',
  partial: 'bg-amber-50 text-amber-900 ring-1 ring-amber-200',
  prototype: 'bg-mist text-slate ring-1 ring-mist-line',
  draft: 'bg-mist text-slate ring-1 ring-mist-line',
  superseded: 'bg-paper text-slate line-through ring-1 ring-line',
}
</script>

<template>
  <span
    class="inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs leading-none font-semibold tracking-normal normal-case"
    :class="CLASSES[status]"
  >
    <span v-if="status === 'live' || status === 'implemented'" class="size-1.5 rounded-full bg-signal" aria-hidden="true" />
    {{ SPEC_STATUS_LABEL[status] }}
  </span>
</template>

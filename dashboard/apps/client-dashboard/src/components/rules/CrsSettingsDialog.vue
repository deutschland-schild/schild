<script setup lang="ts">
import type { RuleRepository } from '@/api/types'
import { Button, Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, formatNumber, Input, NativeSelect, NativeSelectOption, toast } from '@schild/ui'
import { computed, ref, watch } from 'vue'
import { fieldErrors } from '@/api/client'
import { ruleError, useUpdateRuleRepositorySettings } from '@/api/rules'
import OtherGatewaysHint from '@/components/OtherGatewaysHint.vue'
import { CRS_LEVELS, CRS_SINGLE_HIT, crsSettingsText } from '@/lib/rules'

/**
 * Paranoia level and blocking threshold of the CRS (D101). A value equal to the one of the config is not
 * sent, so the file keeps deciding it; saving both as they stand there removes what the dashboard set.
 */
const props = defineProps<{ repo: RuleRepository }>()
const open = defineModel<boolean>('open', { default: false })

const level = ref(1)
const threshold = ref(5)
const touched = ref(false)
const server = ref<Record<string, string>>({})
const failed = ref<string | null>(null)

const crs = computed(() => props.repo.crs)
const config = computed(() => ({ level: crs.value?.config_paranoia_level ?? 1, threshold: crs.value?.config_inbound_anomaly_threshold ?? 5 }))

watch(open, (v) => {
  if (!v || !crs.value) return
  level.value = crs.value.paranoia_level
  threshold.value = crs.value.inbound_anomaly_threshold
  touched.value = false
  server.value = {}
  failed.value = null
}, { immediate: true })

/** Set in the Caddyfile, so it can only be changed there. */
const fixed = computed(() => ({ level: !!crs.value?.fixed.includes('paranoia_level'), threshold: !!crs.value?.fixed.includes('inbound_anomaly_threshold') }))

const atConfig = computed(() => level.value === config.value.level && threshold.value === config.value.threshold)
function fillConfig() {
  level.value = config.value.level
  threshold.value = config.value.threshold
}

/** Rules that would run on top of those that run now. */
const moreRules = computed(() => {
  const all = crs.value?.rules_per_level
  return all ? (all[level.value - 1] ?? 0) - (all[crs.value!.paranoia_level - 1] ?? 0) : 0
})

const errors = computed(() => ({
  level: server.value.paranoia_level ? 'Eine Stufe von 1 bis 4.' : null,
  threshold: server.value.inbound_anomaly_threshold || (touched.value && !(Number.isInteger(threshold.value) && threshold.value >= 1 && threshold.value <= 100))
    ? 'Eine ganze Zahl zwischen 1 und 100.'
    : null,
}))

const update = useUpdateRuleRepositorySettings()
async function submit() {
  touched.value = true
  server.value = {}
  failed.value = null
  if (Object.values(errors.value).some(Boolean)) return
  const body = {
    ...(level.value !== config.value.level ? { paranoia_level: level.value } : {}),
    ...(threshold.value !== config.value.threshold ? { inbound_anomaly_threshold: threshold.value } : {}),
  }
  try {
    const r = await update.mutateAsync({ id: props.repo.id, body })
    open.value = false
    toast.success(atConfig.value ? 'OWASP CRS: Änderung zurückgenommen' : 'OWASP CRS: Werte geändert', { description: r.crs ? `${crsSettingsText(r.crs.paranoia_level, r.crs.inbound_anomaly_threshold)}.` : undefined })
  }
  catch (err) {
    server.value = fieldErrors(err)
    if (!Object.keys(server.value).length) failed.value = ruleError(err)
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="max-h-[90vh] overflow-y-auto sm:max-w-lg">
      <form class="grid gap-5" novalidate data-testid="crs-settings-form" @submit.prevent="submit">
        <DialogHeader>
          <DialogTitle>Strenge und Schwelle von OWASP CRS</DialogTitle>
          <DialogDescription>
            Beide Werte gelten für alle Websites auf diesem Server. Schild lädt die Regeln nach dem Speichern neu, ohne Neustart.
          </DialogDescription>
        </DialogHeader>

        <div class="grid gap-2">
          <label for="crs-settings-level" class="text-sm font-medium">Strenge: Wie viele Regeln laufen? (Paranoia-Level)</label>
          <NativeSelect id="crs-settings-level" v-model.number="level" :disabled="fixed.level" :aria-invalid="!!errors.level" data-testid="crs-settings-level">
            <NativeSelectOption v-for="l in CRS_LEVELS" :key="l.value" :value="l.value">
              {{ l.label }}: {{ formatNumber(crs?.rules_per_level[l.value - 1] ?? 0) }} Regeln
            </NativeSelectOption>
          </NativeSelect>
          <p v-if="fixed.level" class="text-sm text-muted-foreground" data-testid="crs-settings-level-fixed">
            Steht im Caddyfile und lässt sich nur dort ändern.
          </p>
          <OtherGatewaysHint :settings="[{ path: 'waf.crs.paranoia_level' }]" />
          <p v-if="errors.level" class="text-sm text-destructive" role="alert">
            {{ errors.level }}
          </p>
          <p v-if="level === crs?.paranoia_level && repo.counts.disabled" class="text-sm" data-testid="crs-settings-disabled">
            {{ repo.counts.disabled === 1 ? '1 davon ist ausgeschaltet.' : `${formatNumber(repo.counts.disabled)} davon sind ausgeschaltet.` }}
          </p>
          <p class="text-sm text-muted-foreground" data-testid="crs-settings-level-hint">
            <template v-if="moreRules > 0">
              Dann laufen {{ formatNumber(moreRules) }} zusätzliche Regeln. Sie finden mehr und schlagen öfter bei normalen Anfragen an. Was sie bei dir sperren, weiß Schild erst, wenn sie laufen. Sieh danach in den Ereignissen nach, was neu gesperrt wird.
            </template>
            <template v-else>
              Jede höhere Stufe lädt zusätzliche Regeln, die auch mehr normale Anfragen treffen.
            </template>
          </p>
        </div>

        <div class="grid gap-2">
          <span class="text-sm font-medium">Schwelle: Ab wann wird gesperrt?</span>
          <div class="flex flex-wrap items-center gap-2 text-sm">
            <span>Sperrt ab</span>
            <Input v-model.number="threshold" type="number" min="1" max="100" class="w-24" :disabled="fixed.threshold" aria-label="Punkte, ab denen gesperrt wird" :aria-invalid="!!errors.threshold" data-testid="crs-settings-threshold" />
            <span>Punkten</span>
          </div>
          <p v-if="fixed.threshold" class="text-sm text-muted-foreground" data-testid="crs-settings-threshold-fixed">
            Steht im Caddyfile und lässt sich nur dort ändern.
          </p>
          <OtherGatewaysHint :settings="[{ path: 'waf.crs.inbound_anomaly_threshold' }]" />
          <p v-if="errors.threshold" class="text-sm text-destructive" role="alert">
            {{ errors.threshold }}
          </p>
          <p class="text-sm text-muted-foreground">
            Jede Regel, die anschlägt, gibt Punkte: ein kritischer Treffer 5, ein leichterer 2 bis 4. Erreicht eine Anfrage die Schwelle, sperrt Schild sie. Ein kleinerer Wert ist strenger.
          </p>
          <p v-if="threshold > CRS_SINGLE_HIT" class="rounded-xl border border-status-warning/40 bg-status-warning-subtle p-3 text-sm" role="status" data-testid="crs-settings-threshold-hint">
            Über 5 Punkten kommt eine Anfrage mit einem einzelnen kritischen Treffer durch.
          </p>
        </div>

        <div class="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-muted p-3 text-sm">
          <p data-testid="crs-settings-config">
            <span class="font-medium">Ohne Änderung im Dashboard:</span> {{ crsSettingsText(config.level, config.threshold) }}
          </p>
          <Button v-if="!atConfig" type="button" variant="outline" size="sm" data-testid="crs-settings-reset" @click="fillConfig">
            Diese Werte einsetzen
          </Button>
        </div>

        <p v-if="failed" class="text-sm text-destructive" role="alert">
          {{ failed }}
        </p>

        <DialogFooter>
          <Button type="button" variant="outline" @click="open = false">
            Abbrechen
          </Button>
          <Button type="submit" :disabled="update.isPending.value" data-testid="crs-settings-submit">
            {{ update.isPending.value ? 'Wird gespeichert …' : 'Speichern' }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>

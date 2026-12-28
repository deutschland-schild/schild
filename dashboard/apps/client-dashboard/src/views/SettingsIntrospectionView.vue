<script setup lang="ts">
import { Card, ErrorState, formatNumber, PageHeader, Skeleton } from '@schild/ui'
import { computed } from 'vue'
import { errorMessage } from '@/api/client'
import { useSettingsIntrospection } from '@/api/settings-introspection'
import CaddyfileSettings from '@/components/CaddyfileSettings.vue'
import SettingRows from '@/components/SettingRows.vue'
import SiteSettings from '@/components/SiteSettings.vue'
import { list } from '@/lib/group'
import { settingsOverview } from '@/lib/settings-introspection'

/**
 * Page "Was gilt wo" (RFC-0182): every setting with its value and where it comes from, in a cluster on every
 * gateway, the differences first. Read only.
 */
const q = useSettingsIntrospection(true, 'always')
const o = computed(() => q.data.value ? settingsOverview(q.data.value) : null)
/** What is no setting of schild itself: the websites, the options of Caddy, rules.d. */
const sites = computed(() => q.data.value?.settings.some(s => s.area !== 'schild') ?? false)
</script>

<template>
  <div data-testid="settings-introspection">
    <PageHeader title="Was gilt wo" description="Welcher Wert gerade gilt und woher er kommt. Steht eine Einstellung im Caddyfile, gilt sie. Sonst gilt der Wert aus dem Dashboard, sonst der Standard." />

    <ErrorState v-if="q.isError.value && !o" title="Die Einstellungen lassen sich gerade nicht laden" :description="errorMessage(q.error.value)" @retry="q.refetch()" />
    <div v-else-if="!o" class="space-y-3">
      <Skeleton v-for="i in 3" :key="i" class="h-24 w-full" />
    </div>
    <div v-else class="space-y-6">
      <p v-if="o.silent.length" class="rounded-lg border border-status-warning/30 bg-status-warning-subtle px-3 py-2 text-sm" role="note" data-testid="settings-silent">
        Keine Auskunft von {{ list(o.silent) }}. {{ o.silent.length === 1 ? 'Der Server antwortet' : 'Die Server antworten' }} gerade nicht oder {{ o.silent.length === 1 ? 'läuft' : 'laufen' }} mit einer älteren Version. Ob dort etwas anderes gilt, ist offen.
      </p>

      <section v-if="!o.alone" aria-labelledby="settings-differing-title" data-testid="settings-differing">
        <h2 id="settings-differing-title" class="mb-3 text-lg font-semibold">
          Unterschiede ({{ formatNumber(o.differing.length) }})
        </h2>
        <Card v-if="o.differing.length" class="gap-0 py-0">
          <SettingRows :rows="o.differing" />
        </Card>
        <p v-else class="text-sm text-muted-foreground">
          Zwischen den Servern, die geantwortet haben, gibt es keinen Unterschied.
        </p>
      </section>

      <section v-if="o.meantToDiffer.length" aria-labelledby="settings-meant-title" data-testid="settings-meant-to-differ">
        <h2 id="settings-meant-title" class="mb-1 text-lg font-semibold">
          Darf verschieden sein ({{ formatNumber(o.meantToDiffer.length) }})
        </h2>
        <p class="mb-3 text-sm text-muted-foreground">
          Diese Einstellungen gehören zu einem einzelnen Server, zum Beispiel sein Name.
        </p>
        <Card class="gap-0 py-0">
          <SettingRows :rows="o.meantToDiffer" />
        </Card>
      </section>

      <template v-if="o.alone">
        <CaddyfileSettings :settings="q.data.value!.settings" :gateway="q.data.value!.gateways[0]!.id" />
        <details v-if="sites" class="rounded-xl border bg-card" data-testid="settings-sites">
          <summary class="cursor-pointer px-4 py-3 font-semibold select-none">
            Websites und Caddy
          </summary>
          <SiteSettings :settings="q.data.value!.settings" :gateway="q.data.value!.gateways[0]!.id" class="border-t" />
        </details>
      </template>
      <details v-else class="rounded-xl border bg-card" data-testid="settings-same">
        <summary class="cursor-pointer px-4 py-3 font-semibold select-none">
          {{ o.sameTitle }} ({{ formatNumber(o.same.length) }})
        </summary>
        <SettingRows :rows="o.same" class="border-t" />
      </details>

      <p class="text-sm text-muted-foreground">
        Was ein Geheimnis sein könnte, zeigt Schild nicht an, zum Beispiel Kopfzeilen, Passwörter und Angaben fremder Plugins.
      </p>
    </div>
  </div>
</template>

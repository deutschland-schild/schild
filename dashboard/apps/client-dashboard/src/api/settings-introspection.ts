/** Which value of a setting applies on which gateway (RFC-0182). For display only. */
import type { MaybeRefOrGetter } from 'vue'
import type { components } from './generated/schema'
import { unwrap } from '@schild/app-kit'
import { useQuery } from '@tanstack/vue-query'
import { computed, toValue } from 'vue'
import { api } from './client'

type S = components['schemas']
export type SettingsIntrospection = S['SettingsIntrospection']
export type IntrospectedSetting = S['IntrospectedSetting']
export type IntrospectedValue = IntrospectedSetting['values'][number]

export const settingsIntrospectionKeys = { all: ['settings-introspection'] as const }

/** The gateway asks the others for this answer, so nothing polls it. The gateway keeps theirs for a minute. */
export function useSettingsIntrospection(enabled: MaybeRefOrGetter<boolean> = true, refetchOnMount: boolean | 'always' = true) {
  return useQuery({
    queryKey: settingsIntrospectionKeys.all,
    queryFn: () => unwrap(api.GET('/settings-introspection')),
    staleTime: 60_000,
    refetchOnMount,
    enabled: computed(() => toValue(enabled)),
  })
}

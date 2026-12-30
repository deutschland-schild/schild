/** Which value of a setting applies on which gateway (RFC-0182): the fixture on the gateways of the mock. */
import type { GroupStatus } from '@/api/group'
import type { IntrospectedValue, SettingsIntrospection } from '@/api/settings-introspection'
import { gateways } from '@/lib/group'
import fixture from '../../../../../contracts/api/fixtures/client/getSettingsIntrospection.json'

/** The values of web-2 are its own where the group says that its configuration differs, else those of web-1. */
export function settingsIntrospectionOf(group: GroupStatus): SettingsIntrospection {
  const { gateways: [first, second], settings } = fixture as SettingsIntrospection
  if (group.mode === 'single') {
    return {
      gateways: [{ id: 'local', name: 'web-1', self: true, state: 'known' }],
      settings: settings.map(s => ({ ...s, comparison: 'same', values: [{ ...s.values.find(v => v.gateway === first!.id)!, gateway: 'local' }] })),
    }
  }
  const all = gateways(group).map(m => ({ id: m.id, name: m.name, self: m.state === 'self', state: m.state === 'unreachable' ? 'unknown' as const : 'known' as const }))
  return {
    gateways: all,
    settings: settings.map((s) => {
      const other = (name: string) => group.config?.differing?.includes(name)
      const values = all.filter(g => g.state === 'known').map((g): IntrospectedValue => {
        const own = s.path === 'node_name' ? { hidden: false, value: g.name } : s.values.find(v => v.gateway === (other(g.name) ? second! : first!).id)!
        return { ...own, gateway: g.id }
      })
      const same = values.every(v => v.value === values[0]!.value) && !(s.comparison === 'differs' && values.some(v => v.hidden) && all.some(g => other(g.name)))
      const oneSource = values.every(v => (v.source === 'caddyfile') === (values[0]!.source === 'caddyfile'))
      return { ...s, comparison: same ? oneSource ? 'same' as const : 'other_source' as const : 'differs' as const, values }
    }),
  }
}

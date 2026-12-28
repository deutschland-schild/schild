/** Words and order for the page "Was gilt wo" and for the hint at a control (RFC-0182). */
import type { IntrospectedSetting, IntrospectedValue, SettingsIntrospection } from '@/api/settings-introspection'
import { list } from './group'

export const SETTINGS_INTROSPECTION_PATH = '/settings/introspection'

export const SOURCES: Record<NonNullable<IntrospectedValue['source']>, string> = {
  caddyfile: 'Caddyfile',
  dashboard: 'Dashboard',
  default: 'Standard',
}

/** The setting as the Caddyfile names it, with the website or the listener in front. */
export function settingLabel(s: IntrospectedSetting): string {
  const path = s.path === '*' ? 'weitere Angaben' : s.path.replace(/\.\*(?= \(\d+\)$|$)/, ', weitere Angaben')
  if (s.area === 'website') return `${s.place || 'Alle Websites'} · ${path}`
  if (s.area === 'caddy') return ['Caddy', s.place, path].filter(Boolean).join(' · ')
  return path
}

export function valueText(v: IntrospectedValue): string {
  if (v.hidden) return 'Wert verborgen'
  return v.value || 'nicht gesetzt'
}

export interface SettingRow {
  key: string
  label: string
  /** One line per value: the gateways that have it, unless every gateway of the page has it. */
  values: { gateways: string, text: string, plain: boolean, source: string }[]
  note: string | null
}

export interface SettingsOverview {
  /** Gateways that told nothing. */
  silent: string[]
  differing: SettingRow[]
  meantToDiffer: SettingRow[]
  same: SettingRow[]
  sameTitle: string
  alone: boolean
}

export function settingsOverview(d: SettingsIntrospection): SettingsOverview {
  const name = new Map(d.gateways.map(g => [g.id, g.name]))
  const known = d.gateways.filter(g => g.state === 'known')
  const silent = d.gateways.filter(g => g.state === 'unknown').map(g => g.name)
  const alone = d.gateways.length === 1

  const row = (s: IntrospectedSetting): SettingRow => {
    const differs = s.comparison !== 'same'
    const lines = new Map<string, { names: string[], text: string, plain: boolean, source: string }>()
    for (const v of s.values) {
      const source = v.source ? SOURCES[v.source] : ''
      // Where the values are the same, only the source can be another one.
      const key = differs ? v.gateway : source
      const line = lines.get(key) ?? { names: [], text: valueText(v), plain: v.hidden || !v.value, source }
      line.names.push(name.get(v.gateway) ?? v.gateway)
      lines.set(key, line)
    }
    const told = new Set(s.values.map(v => v.gateway))
    const missing = known.filter(g => !told.has(g.id)).map(g => g.name)
    return {
      key: `${s.area}\n${s.place ?? ''}\n${s.path}`,
      label: settingLabel(s),
      values: [...lines.values()].map(l => ({ gateways: differs || lines.size > 1 ? list(l.names) : '', text: l.text, plain: l.plain, source: l.source })),
      note: [differs ? differenceNote(s) : '', missing.length ? `Keine Auskunft von ${list(missing)}.` : ''].filter(Boolean).join(' ') || null,
    }
  }
  const differing = d.settings.filter(s => s.comparison !== 'same')
  return {
    silent,
    differing: differing.filter(s => !s.meant_to_differ).map(row),
    meantToDiffer: differing.filter(s => s.meant_to_differ).map(row),
    same: d.settings.filter(s => s.comparison === 'same').map(row),
    // "Überall" only when every gateway told its settings.
    sameTitle: alone ? 'Alle Einstellungen' : known.length < 2 ? `Einstellungen von ${list(known.map(g => g.name))}` : silent.length ? `Gleich auf ${list(known.map(g => g.name))}` : 'Überall gleich',
    alone,
  }
}

/** What the values themselves do not show. */
function differenceNote(s: IntrospectedSetting): string {
  if (s.comparison === 'other_source') return 'Derselbe Wert, aber er steht nicht überall im Caddyfile.'
  if (s.values.length < 2 || !s.values.every(v => valueText(v) === valueText(s.values[0]!))) return ''
  return s.values[0]!.hidden ? 'Die Werte sind verschieden.' : 'Verschieden ist ein Teil, den Schild nicht anzeigt.'
}

/**
 * What a control says about the gateways on which a change has no effect, because their Caddyfile sets the
 * value. null when there is none, and when the control itself is fixed by the Caddyfile of this gateway.
 */
export function otherGatewaysHint(d: SettingsIntrospection | undefined, path: string): string | null {
  const setting = d?.settings.find(s => s.area === 'schild' && s.path === path)
  const self = d?.gateways.find(g => g.self)?.id
  if (!setting || setting.meant_to_differ || setting.values.find(v => v.gateway === self)?.source === 'caddyfile') return null
  const byValue = new Map<string, string[]>()
  for (const v of setting.values) {
    if (v.source !== 'caddyfile') continue
    const names = byValue.get(v.value) ?? []
    names.push(d!.gateways.find(g => g.id === v.gateway)?.name ?? v.gateway)
    byValue.set(v.value, names)
  }
  if (!byValue.size) return null
  return [...byValue].map(([value, names]) => `Gilt nicht auf ${list(names)}, dort steht „${value}“ im Caddyfile.`).join(' ')
}

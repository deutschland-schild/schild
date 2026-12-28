/**
 * The settings of one gateway as its Caddyfile: every line of the reference page (docs/gateway/05-caddyfile.md)
 * with the value that applies now. The page has the meaning, the possible values and the value ab Werk; a Go test
 * compares it with the gateway (gateway/caddyplugin/standard/caddyfile_reference_test.go).
 */
import type { IntrospectedSetting, IntrospectedValue } from '@/api/settings-introspection'
import reference from '../../../../../docs/gateway/05-caddyfile.md?raw'

export type Text = { text: string, code: boolean }[]

interface Row { meaning: Text, values: Text, dashboard: boolean, applies: string }

export interface SettingLine {
  path: string
  depth: number
  name: string
  value: string
  opens: boolean
  /** The value ab Werk; empty when there is none. */
  standard: string
  /** changed: not the value ab Werk. set: in the Caddyfile, but as ab Werk. */
  state: 'changed' | 'set' | 'default' | 'none' | 'block'
  source: IntrospectedValue['source']
  /** Blocks less than ab Werk. */
  weaker: boolean
  comment: string
  row: Row | null
  /** The paths of the blocks around it. */
  within: string[]
}

/** The cell of a table: code in backticks, links as their text. */
function textOf(cell: string): Text {
  return cell.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').split('`').map((text, i) => ({ text, code: i % 2 === 1 })).filter(t => t.text)
}

function rowsOf(page: string): Map<string, Row> {
  const rows = new Map<string, Row>()
  let applies = ''
  for (const line of page.slice(page.indexOf('\n## ')).split('\n')) {
    if (line.startsWith('## ')) applies = ''
    applies ||= line.match(/^Eine Änderung gilt[^.]*\./)?.[0] ?? ''
    const cells = line.split(/(?<!\\)\|/).slice(1, -1).map(c => c.trim())
    const name = cells[0]?.match(/^`(.+)`$/)?.[1]
    if (name && cells.length === 4) rows.set(name, { meaning: textOf(cells[1]!), values: textOf(cells[2]!), dashboard: cells[3] === 'ja', applies })
  }
  return rows
}

interface ReferenceLine { path: string, key: string, depth: number, name: string, value: string, off: boolean, opens: boolean, comment: string, within: string[], example: boolean }

/** The names behind these are part of the path; the reference has one row for all of them. */
const NAMED = ['scenario', 'detector']
/** Made-up entries of the page: what a gateway really has comes from its settings. */
const EXAMPLES = ['rate_limit', 'entry', 'headers', 'resource_attributes']

/** The lines in the block schild of the global options. */
function linesOf(page: string): ReferenceLine[] {
  const code = page.match(/```caddyfile\n([\s\S]*?)```/)?.[1] ?? ''
  const lines: ReferenceLine[] = []
  const open: { path: string, key: string, example: boolean }[] = []
  for (const raw of code.split('\n').slice(2)) {
    if (!raw.trim()) continue
    const off = /^\s*# /.test(raw)
    const [setting = '', ...comments] = raw.replace(/^\s*(# \s*)?/, '').split('  # ')
    if (setting === '}') {
      if (!open.pop()) break
      continue
    }
    const [name = '', ...words] = setting.replace(/ \{$/, '').split(' ')
    const around = open.at(-1)
    const join = (a: string | undefined, b: string) => a ? `${a}.${b}` : b
    const named = NAMED.includes(name)
    const line: ReferenceLine = {
      name, off, value: words.join(' '), opens: setting.endsWith('{'), comment: comments.join('  # '), depth: open.length, within: open.map(o => o.path),
      path: join(around?.path, named ? `${name}.${words[0]}` : name), key: join(around?.key, name), example: !!around?.example || (off && EXAMPLES.includes(name)),
    }
    lines.push(line)
    if (line.opens) open.push(line)
  }
  return lines
}

const rows = rowsOf(reference)
const page = linesOf(reference)

const UNITS: Record<string, number> = { ms: 1, s: 1e3, m: 6e4, h: 36e5, d: 864e5, B: 1, KiB: 2 ** 10, MiB: 2 ** 20, GiB: 2 ** 30, KB: 1e3, MB: 1e6, GB: 1e9 }
/** 48h and 2d are the same time, 12.5MiB and 12800KiB the same size. */
function amount(value: string): string {
  const m = value.match(/^([\d.]+)(ms|[smhd]|B|[KMG]i?B)$/)
  return m ? `${Number(m[1]) * UNITS[m[2]!]!}${/B$/.test(m[2]!) ? 'B' : 'ms'}` : value
}
const equal = (a: string, b: string) => amount(a) === amount(b)

const STRENGTH = ['off', 'detect', 'block']
function isWeaker(path: string, value: string, standard: string): boolean {
  if (path === 'profile') return value === 'test'
  return path.endsWith('.mode') && STRENGTH.includes(value) && STRENGTH.indexOf(value) < STRENGTH.indexOf(standard)
}

/** The lines of schild { } on one gateway, in the order of the reference. */
export function settingLines(settings: IntrospectedSetting[], gateway: string): SettingLine[] {
  const open = new Map<string, IntrospectedValue>()
  for (const s of settings) {
    const v = s.values.find(x => x.gateway === gateway)
    if (s.area === 'schild' && v) open.set(s.path, v)
  }
  const lines: SettingLine[] = []
  for (const l of page) {
    if (l.example) continue
    const v = open.get(l.path)
    open.delete(l.path)
    const standard = l.off || NAMED.includes(l.name) ? '' : l.value
    const line: SettingLine = { ...l, value: NAMED.includes(l.name) ? l.value : standard, standard, state: 'default', source: v?.source, weaker: false, row: rows.get(l.key) ?? null }
    const told = v && (v.hidden || v.value) && !(v.source === 'default')
    if (told) {
      line.value = v.hidden ? '(verborgen)' : v.value
      line.state = equal(v.value, standard) ? (v.source ? 'set' : 'default') : 'changed'
      line.weaker = isWeaker(l.path, v.value, standard)
    }
    else if (l.opens && !line.value) { line.state = 'block' }
    else if (l.off) { line.state = 'none' }
    lines.push(line)
  }
  // What the reference has no line of its own for: a rate limit, an address, a header.
  for (const [path, v] of open) {
    if (v.source === 'default' || !(v.hidden || v.value)) continue
    const parts = path.split('.')
    let at = -1
    for (let n = parts.length - 1; n > 0 && at < 0; n--) at = lines.findLastIndex(l => l.path === parts.slice(0, n).join('.') || l.within.includes(parts.slice(0, n).join('.')))
    const top = lines.find(l => l.path === parts[0])
    const line: SettingLine = {
      path, depth: top ? 1 : 0, name: top ? parts.slice(1).join('.') : path, value: v.hidden ? '(verborgen)' : v.value, opens: false, standard: '', state: 'changed',
      source: v.source, weaker: false, comment: '', row: rows.get(path) ?? rows.get(parts.slice(0, 2).join('.')) ?? null, within: top ? [top.path] : [],
    }
    lines.splice(at < 0 ? lines.length : at + 1, 0, line)
  }
  // A block that is off, or not set and with nothing in it, is one line.
  const off = new Set(lines.filter(l => l.value === 'off').map(l => l.path))
  const alive = (p: string) => !off.has(p) && lines.some(l => l.within.includes(p) && l.state !== 'none' && l.state !== 'block')
  return lines.filter(l => l.within.every(alive)).map(l => l.opens && !alive(l.path) ? { ...l, opens: false, state: l.state === 'block' ? 'none' as const : l.state } : l)
}

/** Only the chosen lines, with the blocks they stand in. */
export function withBlocks(lines: SettingLine[], chosen: (l: SettingLine) => boolean): SettingLine[] {
  const keep = new Set<string>()
  for (const l of lines) if (chosen(l)) [...l.within, l.path].forEach(p => keep.add(p))
  const shown = lines.filter(l => keep.has(l.path))
  return shown.map(l => l.opens && !shown.some(x => x.within.includes(l.path)) ? { ...l, opens: false } : l)
}

export function matches(l: SettingLine, search: string): boolean {
  const all = `${l.path} ${l.value} ${l.comment} ${(l.row?.meaning ?? []).map(t => t.text).join('')}`.toLowerCase()
  return search.toLowerCase().split(/\s+/).filter(Boolean).every(w => all.includes(w))
}

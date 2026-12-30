/** The websites and the options of Caddy on one gateway, in the form of a Caddyfile. Schild sees only what Caddy made of the file. */
import type { IntrospectedSetting } from '@/api/settings-introspection'

export interface SiteLine {
  depth: number
  text: string
  /** Nothing of the file itself: a closing brace, or that something is hidden. */
  quiet: boolean
}

interface Node { name: string, value: string, hidden: boolean, inside: Map<string, Node> }
const node = (name: string): Node => ({ name, value: '', hidden: false, inside: new Map() })

/** A name with other characters, such as a path of the website, is not split at its dots. */
const NAMES = /^(?:[\w-]+(?: \(\d+\))?\.)*(?:[\w-]+(?: \(\d+\))?|\*(?: \(\d+\))?)$/

function blockOf(s: IntrospectedSetting): string[] {
  if (s.area === 'website') return [s.place || '# Alle Websites']
  if (s.area === 'rules') return ['# rules.d']
  return s.place ? ['', `servers ${s.place}`] : ['']
}

export function siteLines(settings: IntrospectedSetting[], gateway: string): SiteLine[] {
  const root = node('')
  for (const s of settings) {
    const v = s.values.find(x => x.gateway === gateway)
    if (s.area === 'schild' || !v) continue
    let at = root
    for (const key of [...blockOf(s), ...(NAMES.test(s.path) ? s.path.split('.') : [s.path])]) {
      // The number tells two directives of one name apart, it is not in the file.
      if (!at.inside.has(key)) at.inside.set(key, node(key.replace(/ \(\d+\)$/, '')))
      at = at.inside.get(key)!
    }
    at.value = v.value
    at.hidden = v.hidden
  }
  const lines: SiteLine[] = []
  const write = (n: Node, depth: number) => {
    const inside = [...n.inside.values()]
    if (n.name === '*') {
      lines.push({ depth, text: '# Weiteres verborgen', quiet: true })
      return
    }
    const head = [n.name, n.hidden ? '(verborgen)' : n.value].filter(Boolean).join(' ')
    const opens = inside.length > 0 || depth === 0
    lines.push({ depth, text: [head, opens ? '{' : ''].filter(Boolean).join(' '), quiet: n.hidden })
    if (!opens) return
    inside.forEach(i => write(i, depth + 1))
    lines.push({ depth, text: '}', quiet: true })
  }
  for (const n of root.inside.values()) {
    // No block of the file: a comment, and what belongs to it below.
    if (n.name.startsWith('# ')) {
      lines.push({ depth: 0, text: n.name, quiet: true })
      n.inside.forEach(i => write(i, 1))
    }
    else { write(n, 0) }
  }
  return lines
}

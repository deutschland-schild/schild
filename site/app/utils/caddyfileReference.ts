// The page with every setting (docs/gateway/05-caddyfile.md) as data for CaddyfileReference.vue: the lines of its
// Caddyfile, and the rows of its tables. The page is the only source; a Go test compares it with the gateway
// (gateway/caddyplugin/standard/caddyfile_reference_test.go).

export type Text = { text: string, code?: boolean }[]

export type SettingRow = {
  meaning: Text
  values: Text
  dashboard: boolean
  // "Eine Änderung gilt nach einem Reload."
  applies: string
  // id of the heading above the table
  section: string
}

export type CaddyfileLine = {
  depth: number
  // Off by default: a comment in the Caddyfile, with an example.
  off: boolean
  name: string
  value: string
  opens: boolean
  comment: string
  // Key of its row, such as waf.crs.mode. '' for a line that is no setting of Schild.
  path: string
  // Unique on the page, for the link: scenarios and detectors share the rows, but each has lines of its own.
  id: string
  // Index of the line that opens the block around it, -1 for none.
  parent: number
}

const isTag = (node: any, tag: string) => Array.isArray(node) && node[0] === tag
const childrenOf = (node: any): any[] => Array.isArray(node) ? node.slice(2) : []
const plain = (node: any): string => typeof node === 'string' ? node : childrenOf(node).map(plain).join('')

function textOf(node: any): Text {
  return childrenOf(node).flatMap((child): Text => {
    if (typeof child === 'string') return [{ text: child }]
    return child[0] === 'code' ? [{ text: plain(child), code: true }] : textOf(child)
  })
}

// The rows of the tables by the name of the setting. body is the minimark body of the page.
export function settingRows(body: any): Map<string, SettingRow> {
  const rows = new Map<string, SettingRow>()
  let section = ''
  let applies = ''
  for (const node of body?.value ?? []) {
    if (isTag(node, 'h2')) {
      section = node[1]?.id ?? ''
      applies = ''
    }
    else if (isTag(node, 'p')) {
      applies ||= plain(node).match(/Eine Änderung gilt[^.]*\./)?.[0] ?? ''
    }
    else if (isTag(node, 'table')) {
      for (const part of childrenOf(node).filter(n => isTag(n, 'tbody'))) {
        for (const tr of childrenOf(part).filter(n => isTag(n, 'tr'))) {
          const [name, meaning, values, dashboard] = childrenOf(tr).filter(n => isTag(n, 'td'))
          rows.set(plain(name).trim(), { meaning: textOf(meaning), values: textOf(values), dashboard: plain(dashboard).trim() === 'ja', applies, section })
        }
      }
    }
  }
  return rows
}

export function caddyfileLines(code: string, rows: Map<string, SettingRow>): CaddyfileLine[] {
  const lines: CaddyfileLine[] = []
  const open: number[] = []
  for (const raw of code.replace(/\n$/, '').split('\n')) {
    // The depth comes from the blocks: Nuxt Content makes spaces of the tabs.
    const off = /^\s*# /.test(raw)
    const rest = raw.replace(/^\s*(# \s*)?/, '')
    const [setting = '', ...comments] = rest.split('  # ')
    if (setting === '}') open.pop()
    const words = setting.replace(/ \{$/, '').split(' ')
    const line: CaddyfileLine = {
      depth: open.length, off, name: words[0] ?? '', value: words.slice(1).join(' '), opens: setting.endsWith('{'),
      comment: comments.join('  # '), path: '', id: '', parent: open.at(-1) ?? -1,
    }
    if (setting && setting !== '}' && setting !== '{') {
      const blocks = [...open.map(i => lines[i]!), line]
      line.path = pathOf(blocks.map(b => b.name), rows)
      // Of several blocks with one name, what stands behind it tells them apart.
      const names = blocks.slice(1).map(b => ['scenario', 'detector'].includes(b.name) ? `${b.name}-${b.value}` : b.name)
      if (line.path) line.id = `zeile-${blocks[0]!.name === '{' ? '' : 'website-'}${names.slice(names.length > 1 ? 1 : 0).join('-')}`.replace(/[^A-Za-z0-9-]/g, '-')
    }
    lines.push(line)
    if (line.opens) open.push(lines.length - 1)
  }
  return lines
}

// The key of the row for a line. Below headers and resource_attributes the names are free: such a line has the row
// of its block.
function pathOf(blocks: string[], rows: Map<string, SettingRow>): string {
  const global = blocks[0] === '{'
  if (!global && blocks.length === 2 && blocks[1] === 'schild') return 'website.schild'
  const names = [...(global ? [] : ['website']), ...blocks.slice(2)]
  if (blocks[1] !== 'schild' || blocks.length < 3) return ''
  const path = names.join('.')
  const parent = names.slice(0, -1).join('.')
  return rows.has(path) ? path : rows.has(parent) ? parent : ''
}

// The line alone in the blocks it belongs to, ready for a Caddyfile. '' for a block with nothing behind its name: it
// says nothing by itself.
export function snippet(lines: CaddyfileLine[], index: number): string {
  if (lines[index]!.opens && !lines[index]!.value) return ''
  const chain: CaddyfileLine[] = []
  for (let i = index; i >= 0; i = lines[i]!.parent) chain.unshift(lines[i]!)
  const opens = (l: CaddyfileLine) => l.opens && l !== lines[index]
  const text = chain.map(l => '\t'.repeat(l.depth) + [l.name, l.value].filter(Boolean).join(' ') + (opens(l) && l.name !== '{' ? ' {' : ''))
  const closing = chain.filter(opens).reverse().map(l => '\t'.repeat(l.depth) + '}')
  return [...text, ...closing].join('\n')
}

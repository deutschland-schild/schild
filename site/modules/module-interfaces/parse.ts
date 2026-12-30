export interface ModuleInterface { name: string, on: 'factory' | 'service', text: string, example: string }
export interface ModuleInterfaceGroup { title: string, interfaces: ModuleInterface[] }

const HEADING = 'What a module can do beyond `Build`'
const ROW = /^\| `([^`]+)` \| (factory|service) \| (.+) \| `([a-z_]+)` \|$/

/**
 * Reads the overview of the module interfaces out of gateway/ARCHITECTURE.md: one table below each
 * ### heading. The Go test TestOverviewOfModuleInterfaces checks the same rows against the code.
 */
export function parseModuleInterfaces(markdown: string): ModuleInterfaceGroup[] {
  const section = markdown.split('\n## ').find(part => part.split('\n', 1)[0]!.endsWith(HEADING))
  if (!section) throw new Error('gateway/ARCHITECTURE.md has no section "' + HEADING + '"')
  const groups = section.split('\n### ').slice(1).map((part) => {
    const lines = part.split('\n')
    const interfaces = lines.filter(line => line.startsWith('| `')).map((line) => {
      const row = ROW.exec(line)
      if (!row) throw new Error('gateway/ARCHITECTURE.md: cannot read the row ' + line)
      return { name: row[1]!, on: row[2] as ModuleInterface['on'], text: row[3]!, example: row[4]! }
    })
    return { title: lines[0]!.replaceAll('`', ''), interfaces }
  })
  if (!groups.length || groups.some(group => !group.interfaces.length)) {
    throw new Error('gateway/ARCHITECTURE.md: a part of "' + HEADING + '" has no table')
  }
  return groups
}

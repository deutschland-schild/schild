import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { addTemplate, defineNuxtModule } from '@nuxt/kit'

// Index source metadata only. Include platform-specific files regardless of the build host.
// The static site build has Node but does not require the Go toolchain.
function scan(root: string) {
  const packages: { path: string, files: string[], imports: string[] }[] = []
  function walk(path: string) {
    const dir = join(root, path)
    const files: string[] = []
    const imports = new Set<string>()
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const name = entry.name
      if (/^[._]/.test(name) || name === 'testdata' || name === 'vendor') continue
      if (entry.isDirectory()) walk(path + '/' + name)
      if (!entry.isFile() || !name.endsWith('.go') || name.endsWith('_test.go')) continue
      files.push(name)
      const source = readFileSync(join(dir, name), 'utf8')
      for (const [block] of source.matchAll(/^import\s+(?:\([^)]*\)|[^\n]+)/gm)) {
        const spec = /"github\.com\/deutschland-schild\/schild\/gateway\/((?:caddyplugin|core|feature|internal)(?:\/[^"]+)?)"/g
        for (const match of block.matchAll(spec)) imports.add(match[1]!)
      }
    }
    if (files.length) packages.push({ path, files: files.sort(), imports: [...imports].sort() })
  }
  for (const folder of ['caddyplugin', 'core', 'feature', 'internal']) walk(folder)
  return packages.sort((a, b) => a.path.localeCompare(b.path, 'en'))
}

export default defineNuxtModule({
  setup(_, nuxt) {
    const root = join(nuxt.options.rootDir, '../gateway')
    addTemplate({
      filename: 'gateway-packages.ts',
      getContents: () => 'export default ' + JSON.stringify(scan(root)),
    })
  },
})

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { addTemplate, defineNuxtModule } from '@nuxt/kit'
import { parseModuleInterfaces } from './parse'

// The tables of gateway/ARCHITECTURE.md are the one source of the overview. A table that cannot be
// read fails the build.
export default defineNuxtModule({
  setup(_, nuxt) {
    const file = join(nuxt.options.rootDir, '../gateway/ARCHITECTURE.md')
    addTemplate({
      filename: 'module-interfaces.ts',
      getContents: () => 'export default ' + JSON.stringify(parseModuleInterfaces(readFileSync(file, 'utf8'))),
    })
  },
})

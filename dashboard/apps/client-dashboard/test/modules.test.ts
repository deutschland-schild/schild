import type { ModuleName } from '../src/lib/modules'
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { MODULES } from '../src/lib/modules'
import { bodyText, byTestId, cleanup, mockServer, mountApp } from './helpers'

const mock = mockServer()
beforeAll(() => mock.server.listen({ onUnhandledFrame: 'error' }))
afterEach(() => {
  cleanup()
  mock.reset()
})
afterAll(() => mock.server.close())

const without = (name: ModuleName) => {
  mock.state.session.modules = Object.keys(MODULES).filter(m => m !== name)
}

describe('a build without a module', () => {
  it.each([
    ['crawlers', '/w/app-a.example/ai-crawlers'],
    ['humancheck', '/w/app-a.example/access'],
    ['accesslock', '/w/app-a.example/access'],
    ['allowlist', '/own-ips'],
    ['waf', '/settings/rules'],
    ['waf', '/settings/rules/crs'],
    ['behaviour', '/settings/rules/behaviour'],
    ['behaviour', '/blocks'],
    ['events', '/blocks?view=requests'],
    ['events', '/events'],
    ['audit_log', '/settings/audit'],
    ['agent_api', '/settings'],
    ['server_check', '/server/check'],
  ] as const)('says that %s is missing on %s', async (name, path) => {
    without(name)
    await mountApp(path)
    expect(byTestId(`missing-module-${name}`)).not.toBeNull()
    expect(document.querySelectorAll('[data-testid^="missing-module-"]')).toHaveLength(1)
  })

  it('offers no switch of the missing module and keeps the others', async () => {
    without('humancheck')
    await mountApp('/w/app-a.example/access')
    expect(byTestId('human-check-card')).toBeNull()
    expect(bodyText()).toContain('Wartung')
  })

  it('keeps the page in the menu', async () => {
    without('allowlist')
    await mountApp('/own-ips')
    expect(document.querySelector('a[href$="/own-ips"]')).not.toBeNull()
  })
})

describe('a gateway of an earlier release', () => {
  it('names no modules, and nothing is said to be missing', async () => {
    expect(mock.state.session.modules).toBeUndefined()
    await mountApp('/w/app-a.example/access')
    expect(byTestId('human-check-card')).not.toBeNull()
    expect(document.querySelector('[data-testid^="missing-module-"]')).toBeNull()
  })
})

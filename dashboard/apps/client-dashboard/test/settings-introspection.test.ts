import type { SettingsIntrospection } from '../src/api/settings-introspection'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { otherGatewaysHint, settingLabel, settingsOverview } from '../src/lib/settings-introspection'
import fixture from '../../../../contracts/api/fixtures/client/getSettingsIntrospection.json'
import { bodyText, byTestId, cleanup, mockServer, mountApp, waitFor } from './helpers'

const mock = mockServer()
beforeAll(() => mock.server.listen({ onUnhandledFrame: 'error' }))
afterEach(() => {
  cleanup()
  document.body.innerHTML = ''
  vi.restoreAllMocks()
  mock.reset({})
})
afterAll(() => mock.server.close())

const all = fixture as SettingsIntrospection
const labels = (rows: { label: string }[]) => rows.map(r => r.label)
const row = (label: string) => document.querySelector<HTMLElement>(`[data-setting="${label}"]`)?.textContent?.replace(/\s+/g, ' ').trim()

describe('which value applies where (RFC-0182)', () => {
  it('sorts the settings: differences, what may differ, what is the same', () => {
    const o = settingsOverview(all)
    expect(labels(o.differing)).toEqual(['behaviour.scenario.path_probing.window', 'storage.keep_events', 'waf.crs.mode', 'shop.example · reverse_proxy', 'shop.example · authentication'])
    expect(labels(o.meantToDiffer).sort()).toEqual(['cluster', 'node_name'])
    expect(o.same.length + o.differing.length + o.meantToDiffer.length).toBe(all.settings.length)
    expect(o.silent).toEqual(['web-3'])
  })

  it('never says that a silent gateway has the same settings', () => {
    expect(settingsOverview(all).sameTitle).toBe('Gleich auf web-1 und web-2')
    const known = { ...all, gateways: all.gateways.filter(g => g.state === 'known') }
    expect(settingsOverview(known).sameTitle).toBe('Überall gleich')
    const onlySelf = { ...all, gateways: all.gateways.map(g => g.self ? g : { ...g, state: 'unknown' as const }) }
    expect(settingsOverview(onlySelf).sameTitle).toBe('Einstellungen von web-1')
  })

  it('names a setting as the Caddyfile does', () => {
    const of = (area: 'schild' | 'website' | 'caddy', path: string, place?: string) => settingLabel({ area, path, place, comparison: 'same', meant_to_differ: false, values: [] })
    expect(of('schild', 'waf.crs.mode')).toBe('waf.crs.mode')
    expect(of('website', 'reverse_proxy.*', 'shop.example')).toBe('shop.example · reverse_proxy, weitere Angaben')
    expect(of('website', 'reverse_proxy.* (2)', 'shop.example')).toBe('shop.example · reverse_proxy, weitere Angaben (2)')
    expect(of('website', 'headers')).toBe('Alle Websites · headers')
    expect(of('caddy', 'listen', ':443')).toBe('Caddy · :443 · listen')
  })

  it('says at a control where a change has no effect', () => {
    expect(otherGatewaysHint(all, 'waf.crs.mode')).toBe('Gilt nicht auf web-2, dort steht „detect“ im Caddyfile.')
    // The same value today, and still the Caddyfile decides there.
    expect(otherGatewaysHint(all, 'storage.keep_events')).toBe('Gilt nicht auf web-2, dort steht „30d“ im Caddyfile.')
    // Set in the Caddyfile here too: the control itself is locked.
    expect(otherGatewaysHint(all, 'storage.max_size')).toBeNull()
    // Every gateway has its own.
    expect(otherGatewaysHint(all, 'cluster')).toBeNull()
    expect(otherGatewaysHint(all, 'waf.crs.paranoia_level')).toBeNull()
    expect(otherGatewaysHint(undefined, 'waf.crs.mode')).toBeNull()
  })

  it('shows the page in a cluster', async () => {
    mock.reset({ scenario: 'group' })
    await mountApp('/settings/introspection')
    await waitFor(() => !!byTestId('settings-differing'))
    expect(bodyText()).toContain('Keine Auskunft von web-3')
    expect(row('waf.crs.mode')).toMatch(/web-1 ?block ?Dashboard ?web-2 ?detect ?Caddyfile/)
    expect(row('shop.example · authentication')).toContain('Die Werte sind verschieden.')
    expect(byTestId('settings-meant-to-differ')?.textContent).toContain('node_name')
    expect((byTestId('settings-same') as HTMLDetailsElement).open).toBe(false)
  })

  it('has one column and everything open without a cluster', async () => {
    await mountApp('/settings/introspection')
    await waitFor(() => !!byTestId('settings-same'))
    expect(byTestId('settings-differing')).toBeNull()
    expect((byTestId('settings-same') as HTMLDetailsElement).open).toBe(true)
    expect(row('waf.crs.mode')).toMatch(/^waf\.crs\.mode ?block ?Dashboard$/)
  })

  it('shows the hint at the switch of a rule source, and asks nobody without a difference', async () => {
    mock.reset({ scenario: 'group' })
    await mountApp('/settings/rules/crs')
    await waitFor(() => !!byTestId('other-gateways-hint'))
    expect(byTestId('other-gateways-hint')?.textContent).toContain('Gilt nicht auf web-2, dort steht „detect“ im Caddyfile.')
    cleanup()
    document.body.innerHTML = ''
    mock.reset({ scenario: 'group-ok' })
    const asked: string[] = []
    mock.server.events.on('request:start', ({ request }) => void asked.push(new URL(request.url).pathname))
    await mountApp('/settings/rules/crs')
    await waitFor(() => !!byTestId('repository-switch'))
    expect(asked.some(p => p.endsWith('/group'))).toBe(true)
    expect(asked.some(p => p.endsWith('/settings-introspection'))).toBe(false)
    expect(byTestId('other-gateways-hint')).toBeNull()
  })
})

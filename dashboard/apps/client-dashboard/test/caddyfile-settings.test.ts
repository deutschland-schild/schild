import type { IntrospectedSetting } from '../src/api/settings-introspection'
import { describe, expect, it } from 'vitest'
import { settingLines, withBlocks } from '../src/lib/caddyfile-settings'
import { siteLines } from '../src/lib/caddyfile-sites'

const setting = (path: string, value: string, source: 'caddyfile' | 'dashboard' | 'default', hidden = false): IntrospectedSetting =>
  ({ area: 'schild', path, comparison: 'same', meant_to_differ: false, values: [{ gateway: 'a', value, hidden, source }] })
const line = (settings: IntrospectedSetting[], path: string) => settingLines(settings, 'a').find(l => l.path === path)

describe('the settings as a Caddyfile', () => {
  it('tells a changed value from one that only stands in the Caddyfile', () => {
    expect(line([setting('storage.keep_events', '30d', 'dashboard')], 'storage.keep_events')).toMatchObject({ state: 'changed', value: '30d', standard: '14d' })
    // 48h and 2d, 12.5MiB and 12800KiB: the gateway writes the same value in another way.
    expect(line([setting('monitoring.keep.minute', '2d', 'caddyfile')], 'monitoring.keep.minute')?.state).toBe('set')
    expect(line([setting('limits.request_body_limit', '12800KiB', 'caddyfile')], 'limits.request_body_limit')?.state).toBe('set')
  })
  it('shows the value ab Werk where the gateway names none, and what the setting means', () => {
    const l = line([setting('behaviour.scenario.path_probing.count', '', 'default')], 'behaviour.scenario.path_probing.count')
    expect(l).toMatchObject({ state: 'default', value: '20' })
    expect(l?.row?.meaning.length).toBeGreaterThan(0)
  })
  it('warns only of a mode that blocks less', () => {
    expect(line([setting('waf.crs.mode', 'detect', 'dashboard')], 'waf.crs.mode')?.weaker).toBe(true)
    expect(line([setting('waf.crowdsec.mode', 'block', 'dashboard')], 'waf.crowdsec.mode')?.weaker).toBe(false)
  })
  it('loses no setting without a line of its own, shows no made-up one and no hidden value', () => {
    const lines = settingLines([setting('behaviour.rate_limit.suche.limit', '5', 'caddyfile'), setting('export.otlp.headers.X-Tenant', '', 'caddyfile', true)], 'a')
    expect(lines.find(l => l.path === 'behaviour.rate_limit.suche.limit')?.value).toBe('5')
    expect(lines.find(l => l.path === 'export.otlp.headers.X-Tenant')?.value).toBe('(verborgen)')
    expect(settingLines([], 'a').some(l => l.path.startsWith('behaviour.rate_limit'))).toBe(false)
  })
  it('keeps the blocks around a chosen line', () => {
    expect(withBlocks(settingLines([setting('waf.crs.mode', 'detect', 'dashboard')], 'a'), l => l.state === 'changed').map(l => l.path)).toEqual(['waf', 'waf.crs', 'waf.crs.mode'])
  })
})

describe('the websites as a Caddyfile', () => {
  const site = (area: 'website' | 'caddy' | 'rules', place: string | undefined, path: string, value: string, hidden = false): IntrospectedSetting =>
    ({ area, place, path, comparison: 'same', meant_to_differ: false, values: [{ gateway: 'a', value, hidden, source: 'caddyfile' }] })
  const text = (settings: IntrospectedSetting[]) => siteLines(settings, 'a').map(l => '  '.repeat(l.depth) + l.text)

  it('has one block per website, with what belongs together', () => {
    expect(text([
      site('caddy', undefined, 'grace_period', '30s'),
      site('caddy', ':443', 'server.*', '', true),
      site('website', 'shop.example', 'schild.website', 'shop'),
      site('website', 'shop.example', 'reverse_proxy', '127.0.0.1:8080'),
      site('website', 'shop.example', 'reverse_proxy.stream_close_delay', '5m'),
    ])).toEqual([
      '{', '  grace_period 30s', '  servers :443 {', '    server {', '      # Weiteres verborgen', '    }', '  }', '}',
      'shop.example {', '  schild {', '    website shop', '  }', '  reverse_proxy 127.0.0.1:8080 {', '    stream_close_delay 5m', '  }', '}',
    ])
  })
  it('says that something is hidden, and loses no directive of the same name', () => {
    expect(text([site('website', undefined, 'headers', '', true), site('website', undefined, 'headers (2)', '', true)]))
      .toEqual(['# Alle Websites', '  headers (verborgen)', '  headers (verborgen)'])
  })
  it('does not split a name that is no plain one', () => {
    expect(text([site('website', 'shop.example', 'handle /a.b', '', true)])).toEqual(['shop.example {', '  handle /a.b (verborgen)', '}'])
  })
})

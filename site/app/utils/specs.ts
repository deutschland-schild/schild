// Engineering Specs & ADRs (/specs): rendered statically from ../specs and ../docs/adr.
// Shared by nuxt.config.ts (build time) and the /specs pages – keep free of Nuxt imports.
import { REPO_URL } from './release'

export type SpecStatus = 'draft' | 'accepted' | 'implemented' | 'superseded'
export type AdrStatus = 'accepted' | 'superseded'
export type SpecArea = 'gateway' | 'cluster' | 'lab' | 'dashboard' | 'contracts' | 'process'

export const SPEC_STATUS_LABEL: Record<SpecStatus, string> = {
  draft: 'Draft',
  accepted: 'Accepted',
  implemented: 'Implemented',
  superseded: 'Superseded',
}

export const SPEC_AREA_LABEL: Record<SpecArea, string> = {
  gateway: 'Gateway',
  cluster: 'Cluster',
  lab: 'Lab',
  dashboard: 'Dashboard',
  contracts: 'Contracts',
  process: 'Process',
}

export const SPEC_STATUSES: SpecStatus[] = ['draft', 'accepted', 'implemented', 'superseded']
export const SPEC_AREAS: SpecArea[] = ['gateway', 'cluster', 'lab', 'dashboard', 'contracts', 'process']

// Format ISO date strings or Date instances parsed from YAML frontmatter.
export function formatSpecDate(value?: string | Date | null): string {
  if (!value) return ''
  if (value instanceof Date) return value.toISOString().slice(0, 10)
  return String(value).slice(0, 10)
}

// Repository file path for a /specs or /specs/adr route.
export function specSourceFile(path: string): string | undefined {
  if (path.startsWith('/specs/adr/')) return `docs/adr/${path.slice('/specs/adr/'.length)}.md`
  if (path.startsWith('/specs/')) return `specs/${path.slice('/specs/'.length)}.md`
  return undefined
}

// Parse "#123" or full URL into a clickable GitHub issue/PR URL.
export function githubRefUrl(ref?: string | null): { label: string, href: string } | undefined {
  const trimmed = (ref ?? '').trim()
  if (!trimmed) return undefined
  if (/^https?:\/\//.test(trimmed)) return { label: trimmed.replace(/^https?:\/\/github\.com\/[^/]+\/[^/]+\//, ''), href: trimmed }
  const num = trimmed.match(/^#?(\d+)$/)?.[1]
  if (num) return { label: `#${num}`, href: `${REPO_URL}/issues/${num}` }
  return undefined
}

// Resolve relative Markdown links inside specs/*.md and docs/adr/*.md into /specs routes or GitHub repo links.
export function specHref(raw: string, collection: 'specs' | 'adr'): string {
  if (/^(https?:|mailto:|#)/.test(raw) || raw.startsWith('/')) return raw
  const [target, hash] = raw.split('#')
  const anchor = hash ? `#${hash}` : ''
  const baseDir = collection === 'specs' ? 'specs' : 'docs/adr'
  const parts = `${baseDir}/${target}`.split('/')
  const resolved: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') resolved.pop()
    else resolved.push(part)
  }
  const rel = resolved.join('/')
  const noExt = rel.replace(/\.md$/, '')

  if (noExt.startsWith('specs/') && !noExt.includes('/', 'specs/'.length)) {
    const slug = noExt.slice('specs/'.length)
    if (slug && slug !== 'README' && slug !== '_template') return `/specs/${slug}${anchor}`
  }
  if (noExt.startsWith('docs/adr/') && !noExt.includes('/', 'docs/adr/'.length)) {
    const slug = noExt.slice('docs/adr/'.length)
    if (slug && slug !== 'README' && slug !== '_template') return `/specs/adr/${slug}${anchor}`
  }
  if (noExt.startsWith('docs/gateway/') && !noExt.includes('/', 'docs/gateway/'.length)) {
    const slug = noExt.slice('docs/gateway/'.length)
    if (slug && slug !== 'README') return `/doku/gateway/${slug}${anchor}`
  }
  return `${REPO_URL}/blob/main/${rel}${anchor}`
}

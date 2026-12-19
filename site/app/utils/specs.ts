// Developers Portal (/developers): rendered statically from ../specs/{features,adr,rfcs} and ../contracts/*.md.
// Shared by nuxt.config.ts (build time) and the /developers pages – keep free of Nuxt imports.
import { REPO_URL } from './release'

export type DevCollection = 'features' | 'contracts' | 'adr' | 'rfcs' | 'roadmap'
export type FeatureDomain = 'core' | 'protection' | 'platform'
export type FeatureStatus = 'live' | 'partial' | 'prototype'
export type RfcStatus = 'draft' | 'accepted' | 'implemented' | 'superseded'
export type AdrStatus = 'accepted' | 'superseded'
export type AdrScope = 'cross-cutting' | 'gateway' | 'lab' | 'relay' | 'dashboard'
export type AnySpecStatus = FeatureStatus | RfcStatus | AdrStatus
export type SpecArea = 'gateway' | 'cluster' | 'lab' | 'dashboard' | 'contracts' | 'process'

export const FEATURE_DOMAINS: FeatureDomain[] = ['core', 'protection', 'platform']
export const FEATURE_DOMAIN_LABEL: Record<FeatureDomain, string> = {
  core: 'Core & Request Pipeline',
  protection: 'Protection Features',
  platform: 'Platform, APIs & Operations',
}
export const FEATURE_DOMAIN_SHORT: Record<FeatureDomain, string> = {
  core: 'Core',
  protection: 'Protection',
  platform: 'Platform',
}

export const FEATURE_STATUSES: FeatureStatus[] = ['live', 'partial', 'prototype']
export const ADR_SCOPES: AdrScope[] = ['cross-cutting', 'gateway', 'lab', 'relay', 'dashboard']
export const ADR_SCOPE_LABEL: Record<AdrScope, string> = {
  'cross-cutting': 'Cross-Cutting',
  gateway: 'Gateway',
  lab: 'Lab Server',
  relay: 'Relay',
  dashboard: 'Dashboard',
}
export const RFC_STATUSES: RfcStatus[] = ['draft', 'accepted', 'implemented', 'superseded']
export const SPEC_AREAS: SpecArea[] = ['gateway', 'cluster', 'lab', 'dashboard', 'contracts', 'process']

export const SPEC_STATUS_LABEL: Record<AnySpecStatus, string> = {
  live: 'Live',
  partial: 'Partial',
  prototype: 'Prototype',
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

export function formatSpecDate(value?: string | Date | null): string {
  if (!value) return ''
  if (value instanceof Date) return value.toISOString().slice(0, 10)
  return String(value).slice(0, 10)
}

export function specSourceFile(path: string): string | undefined {
  if (path === '/developers/roadmap') return 'specs/ROADMAP.md'
  if (path.startsWith('/developers/features/')) return `specs/features/${path.slice('/developers/features/'.length)}.md`
  if (path.startsWith('/developers/contracts/')) return `contracts/${path.slice('/developers/contracts/'.length)}.md`
  if (path.startsWith('/developers/adr/')) return `specs/adr/${path.slice('/developers/adr/'.length)}.md`
  if (path.startsWith('/developers/rfcs/')) return `specs/rfcs/${path.slice('/developers/rfcs/'.length)}.md`
  return undefined
}

export function githubRefUrl(ref?: string | null): { label: string, href: string } | undefined {
  const trimmed = (ref ?? '').trim()
  if (!trimmed) return undefined
  if (/^https?:\/\//.test(trimmed)) return { label: trimmed.replace(/^https?:\/\/github\.com\/[^/]+\/[^/]+\//, ''), href: trimmed }
  const num = trimmed.match(/^#?(\d+)$/)?.[1]
  if (num) return { label: `#${num}`, href: `${REPO_URL}/issues/${num}` }
  return undefined
}

// Resolve relative Markdown links inside specs/{features,adr,rfcs}/*.md and contracts/*.md
// into /developers routes or valid GitHub repo links.
export function specHref(raw: string, collection: DevCollection, fileExists?: (relPath: string) => boolean): string {
  if (/^(https?:|mailto:|#)/.test(raw) || raw.startsWith('/')) return raw
  const [target, hash] = raw.split('#')
  const anchor = hash ? `#${hash}` : ''
  const trailingSlash = target.endsWith('/')
  const baseDir = collection === 'contracts' ? 'contracts' : collection === 'roadmap' ? 'specs' : `specs/${collection}`
  const parts = `${baseDir}/${target}`.split('/')
  const resolved: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') resolved.pop()
    else resolved.push(part)
  }
  const rel = resolved.join('/')
  const noExt = rel.replace(/\.md$/, '')

  if (noExt === 'specs/ROADMAP') return `/developers/roadmap${anchor}`
  if (noExt === 'specs/README') return `/developers${anchor}`
  for (const col of ['features', 'adr', 'rfcs'] as const) {
    const prefix = `specs/${col}/`
    if (noExt === `${prefix}README`) return `/developers/${col}${anchor}`
    if (noExt.startsWith(prefix) && !noExt.includes('/', prefix.length)) {
      const slug = noExt.slice(prefix.length)
      if (slug && slug !== '_template') return `/developers/${col}/${slug}${anchor}`
    }
  }
  if (noExt === 'contracts/README') return `/developers/contracts${anchor}`
  if (!trailingSlash && noExt.startsWith('contracts/') && !noExt.includes('/', 'contracts/'.length)) {
    const slug = noExt.slice('contracts/'.length)
    // Route top-level contract Markdown specs directly into /developers/contracts/<slug>.
    if (slug && slug !== 'README' && slug !== 'VERSION' && !slug.includes('.') && (!fileExists || fileExists(`contracts/${slug}.md`))) {
      return `/developers/contracts/${slug}${anchor}`
    }
  }
  if (noExt.startsWith('docs/gateway/') && !noExt.includes('/', 'docs/gateway/'.length)) {
    const slug = noExt.slice('docs/gateway/'.length)
    if (slug && slug !== 'README') return `/doku/gateway/${slug}${anchor}`
  }

  // Nuxt Content strips `.md` from links before afterParse; restore `.md` when linking out to GitHub.
  let gitRel = rel
  if (!trailingSlash && !gitRel.split('/').pop()?.includes('.')) {
    if (fileExists?.(`${gitRel}.md`) || /(?:^|\/)(?:README|_template|CHANGELOG|DEVELOPMENT|CONTRIBUTING|AGENTS)$/.test(gitRel)) {
      gitRel = `${gitRel}.md`
    }
  }
  const kind = trailingSlash ? 'tree' : 'blob'
  return `${REPO_URL}/${kind}/main/${gitRel}${anchor}`
}

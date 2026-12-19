// Engineering Specs Portal (/specs): rendered statically from ../specs/{features,adr,rfcs}.
// Shared by nuxt.config.ts (build time) and the /specs pages – keep free of Nuxt imports.
import { REPO_URL } from './release'

export type FeatureDomain = 'core' | 'protection' | 'platform'
export type FeatureStatus = 'live' | 'partial' | 'prototype'
export type RfcStatus = 'draft' | 'accepted' | 'implemented' | 'superseded'
export type AdrStatus = 'accepted' | 'superseded'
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
  if (path.startsWith('/specs/features/')) return `specs/features/${path.slice('/specs/features/'.length)}.md`
  if (path.startsWith('/specs/adr/')) return `specs/adr/${path.slice('/specs/adr/'.length)}.md`
  if (path.startsWith('/specs/rfcs/')) return `specs/rfcs/${path.slice('/specs/rfcs/'.length)}.md`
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

// Resolve relative Markdown links inside specs/{features,adr,rfcs}/*.md into /specs routes or GitHub repo links.
export function specHref(raw: string, collection: 'features' | 'adr' | 'rfcs'): string {
  if (/^(https?:|mailto:|#)/.test(raw) || raw.startsWith('/')) return raw
  const [target, hash] = raw.split('#')
  const anchor = hash ? `#${hash}` : ''
  const baseDir = `specs/${collection}`
  const parts = `${baseDir}/${target}`.split('/')
  const resolved: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') resolved.pop()
    else resolved.push(part)
  }
  const rel = resolved.join('/')
  const noExt = rel.replace(/\.md$/, '')

  for (const col of ['features', 'adr', 'rfcs'] as const) {
    const prefix = `specs/${col}/`
    if (noExt.startsWith(prefix) && !noExt.includes('/', prefix.length)) {
      const slug = noExt.slice(prefix.length)
      if (slug && slug !== 'README' && slug !== '_template') return `/specs/${col}/${slug}${anchor}`
    }
  }
  if (noExt.startsWith('docs/gateway/') && !noExt.includes('/', 'docs/gateway/'.length)) {
    const slug = noExt.slice('docs/gateway/'.length)
    if (slug && slug !== 'README') return `/doku/gateway/${slug}${anchor}`
  }
  return `${REPO_URL}/blob/main/${rel}${anchor}`
}

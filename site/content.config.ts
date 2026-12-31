import { defineCollection, defineContentConfig, z } from '@nuxt/content'
import { fileURLToPath } from 'node:url'
import { COLLECTIONS, UNPUBLISHED_CONCEPT } from './app/utils/hub'

// The site renders Markdown directly from ../docs, ../specs, and ../contracts so the repository stays the single source of truth.
// Documentation hub (/doku): gateway docs, concept, brand, personas & user stories (German).
// Developers hub (/developers): Feature Specs, Contract Specs, ADRs, and RFCs (English, static, noindex).
// docs/internal/ is a separate private repo and is never built.
const chapterSchema = z.object({
  // Brand docs have no frontmatter; their navigation data comes from BRAND_META in app/utils/hub.ts.
  short: z.string().optional(),
  group: z.string().optional(),
  // Personas only: who is speaking and one quote in their voice (shown on the landing page and the persona page).
  role: z.string().optional(),
  quote: z.string().optional(),
})

// Nuxt Content v3 reserves `id` for its internal collection path; `code` holds the frontmatter `id` (FEAT-01, ADR-0001, RFC-0001).
const featureSchema = z.object({
  code: z.string().optional(),
  title: z.string(),
  domain: z.enum(['core', 'protection', 'platform']),
  status: z.enum(['live', 'partial', 'prototype']),
  updated: z.union([z.string(), z.date()]).optional(),
  summary: z.string().optional(),
})

const contractSchema = z.object({
  slug: z.string().optional(),
  title: z.string().optional(),
  summary: z.string().optional(),
})

const roadmapSchema = z.object({
  title: z.string(),
  updated: z.union([z.string(), z.date()]).optional(),
  summary: z.string().optional(),
})

const adrSchema = z.object({
  code: z.string().optional(),
  title: z.string(),
  scope: z.enum(['cross-cutting', 'gateway', 'lab', 'relay', 'dashboard']),
  status: z.enum(['accepted', 'superseded']),
  date: z.union([z.string(), z.date()]).optional(),
  supersedes: z.string().optional(),
  summary: z.string().optional(),
})

const rfcSchema = z.object({
  code: z.string().optional(),
  title: z.string(),
  status: z.enum(['draft', 'accepted', 'implemented', 'superseded']),
  tier: z.union([z.literal(2), z.literal(3)]),
  area: z.enum(['gateway', 'cluster', 'lab', 'dashboard', 'contracts', 'process']),
  issue: z.string().optional(),
  pr: z.string().optional(),
  updated: z.union([z.string(), z.date()]).optional(),
  summary: z.string().optional(),
})

const src = (dir: string) => fileURLToPath(new URL(`../${dir}`, import.meta.url))

export default defineContentConfig({
  collections: {
    gateway: defineCollection({
      type: 'page',
      source: {
        cwd: src(COLLECTIONS.gateway.dir),
        include: '*.md',
        exclude: ['README.md'],
        prefix: COLLECTIONS.gateway.base,
      },
      schema: chapterSchema,
    }),
    lab: defineCollection({
      type: 'page',
      source: {
        cwd: src(COLLECTIONS.lab.dir),
        include: '*.md',
        exclude: ['README.md'],
        prefix: COLLECTIONS.lab.base,
      },
      schema: chapterSchema,
    }),
    concept: defineCollection({
      type: 'page',
      source: {
        cwd: src(COLLECTIONS.concept.dir),
        include: '*.md',
        exclude: ['README.md', ...UNPUBLISHED_CONCEPT.map(s => `${s}.md`)],
        prefix: COLLECTIONS.concept.base,
      },
      schema: chapterSchema,
    }),
    brand: defineCollection({
      type: 'page',
      source: {
        cwd: src(COLLECTIONS.brand.dir),
        include: '*.md',
        // bildnachweise.md is a repo document only (the site shows no third-party photos).
        exclude: ['README.md', 'bildnachweise.md'],
        prefix: COLLECTIONS.brand.base,
      },
      schema: chapterSchema,
    }),
    stories: defineCollection({
      type: 'page',
      source: {
        cwd: src(COLLECTIONS.stories.dir),
        include: '*.md',
        exclude: ['README.md'],
        prefix: COLLECTIONS.stories.base,
      },
      schema: chapterSchema,
    }),
    features: defineCollection({
      type: 'page',
      source: {
        cwd: src('specs/features'),
        include: '*.md',
        exclude: ['README.md', '_template.md'],
        prefix: '/developers/features',
      },
      schema: featureSchema,
    }),
    contracts: defineCollection({
      type: 'page',
      source: {
        cwd: src('contracts'),
        include: '*.md',
        exclude: ['README.md'],
        prefix: '/developers/contracts',
      },
      schema: contractSchema,
    }),
    adr: defineCollection({
      type: 'page',
      source: {
        cwd: src('specs/adr'),
        include: '*.md',
        exclude: ['README.md', '_template.md'],
        prefix: '/developers/adr',
      },
      schema: adrSchema,
    }),
    rfcs: defineCollection({
      type: 'page',
      source: {
        cwd: src('specs/rfcs'),
        include: '*.md',
        exclude: ['README.md', '_template.md'],
        prefix: '/developers/rfcs',
      },
      schema: rfcSchema,
    }),
    roadmap: defineCollection({
      type: 'page',
      source: {
        cwd: src('specs'),
        include: 'ROADMAP.md',
        prefix: '/developers',
      },
      schema: roadmapSchema,
    }),
  },
})

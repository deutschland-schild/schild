import { defineCollection, defineContentConfig, z } from '@nuxt/content'
import { fileURLToPath } from 'node:url'
import { COLLECTIONS, UNPUBLISHED_CONCEPT } from './app/utils/hub'

// The site renders Markdown directly from ../docs and ../specs so the repository stays the single source of truth.
// Documentation hub (/doku): gateway docs, concept, brand, personas & user stories (German).
// Engineering hub (/specs): feature specifications and ADRs (English, static, noindex).
// docs/internal/ is a separate private repo and is never built.
const chapterSchema = z.object({
  // Brand docs have no frontmatter; their navigation data comes from BRAND_META in app/utils/hub.ts.
  short: z.string().optional(),
  group: z.string().optional(),
  // Personas only: who is speaking and one quote in their voice (shown on the landing page and the persona page).
  role: z.string().optional(),
  quote: z.string().optional(),
})

const specSchema = z.object({
  // Nuxt Content v3 reserves `id` for its internal collection path; `code` holds the frontmatter `id` (e.g. SPEC-0001).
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

const adrSchema = z.object({
  code: z.string().optional(),
  title: z.string(),
  status: z.enum(['accepted', 'superseded']),
  date: z.union([z.string(), z.date()]).optional(),
  supersedes: z.string().optional(),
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
    specs: defineCollection({
      type: 'page',
      source: {
        cwd: src('specs'),
        include: '*.md',
        exclude: ['README.md', '_template.md'],
        prefix: '/specs',
      },
      schema: specSchema,
    }),
    adr: defineCollection({
      type: 'page',
      source: {
        cwd: src('docs/adr'),
        include: '*.md',
        exclude: ['README.md', '_template.md'],
        prefix: '/specs/adr',
      },
      schema: adrSchema,
    }),
  },
})

// Search index for DevSearch.vue: titles, headings and text of all /developers pages, prerendered as one static JSON file.
const MERMAID = /\b(?:flowchart|graph|sequenceDiagram)\b[\s\S]*$/

const LABELS = {
  features: 'Feature',
  contracts: 'Contract',
  adr: 'ADR',
  rfcs: 'RFC',
  roadmap: 'Roadmap',
} as const

export default defineEventHandler(async (event) => {
  const cols = ['features', 'contracts', 'adr', 'rfcs', 'roadmap'] as const
  const all = await Promise.all(
    cols.map(async (c) => {
      const rows = await queryCollectionSearchSections(event, c)
      return rows.map(s => ({
        id: s.id,
        kind: LABELS[c],
        title: s.title,
        titles: s.titles,
        content: s.content.replace(MERMAID, '').trim(),
      }))
    }),
  )
  return all.flat()
})

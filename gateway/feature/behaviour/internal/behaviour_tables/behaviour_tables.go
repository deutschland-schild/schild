// Package behaviour_tables defines the table of the blocks that behaviour keeps over a restart. The
// queries are in internal/stored_blocks.
package behaviour_tables

import (
	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
)

// Tables are the tables for the storage.
func Tables() table_definitions.TablesOfFeature {
	return table_definitions.TablesOfFeature{
		Name: "behaviour",
		Baseline: `
CREATE TABLE kept_blocks (
  client_key TEXT PRIMARY KEY,
  key_bits INTEGER NOT NULL,
  net_class TEXT NOT NULL,
  source TEXT NOT NULL,
  level INTEGER NOT NULL,
  duration_s INTEGER NOT NULL,
  since_ms INTEGER NOT NULL,
  until_ms INTEGER NOT NULL,
  incident TEXT NOT NULL DEFAULT ''
);
`,
		Migrations: []table_definitions.Migration{{Name: "who_decided", SQL: whoDecided}},
		Ending:     []table_definitions.EndingRows{{Table: "kept_blocks", EndColumn: "until_ms"}},
		// Art. 17 GDPR always wins over a kept block (FEAT-05 amendment).
		OfClient: []table_definitions.RowsOfClient{{Table: "kept_blocks", ClientColumn: "client_key"}},
	}
}

// whoDecided marks who decided a kept block: 1 this gateway, 0 another node of its
// group (the block was taken from the group). A node writes only its own decisions to its
// group. A row a build before the mark kept does not say (-1) and counts as this gateway's own.
// It is a migration, so it never changes.
const whoDecided = `ALTER TABLE kept_blocks ADD COLUMN own INTEGER NOT NULL DEFAULT -1;
`

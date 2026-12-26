// Package dashboard_tables defines the tables of the dashboard in schild.db: the accounts that may
// log in, and their sessions. The queries are in internal/stored_accounts.
package dashboard_tables

import "github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"

// Tables are the tables for the storage.
func Tables() table_definitions.TablesOfFeature {
	return table_definitions.TablesOfFeature{
		Name: "dashboard",
		Baseline: `
CREATE TABLE users (
  name TEXT PRIMARY KEY,
  hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_ms INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user TEXT NOT NULL,
  csrf TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL
);
`,
		Shared: []table_definitions.SharedTable{
			{Name: "users", Columns: []string{"name", "hash", "role", "created_ms"}, KeyColumns: 1},
			{Name: "sessions", Columns: []string{"token_hash", "user", "csrf", "created_ms", "expires_ms"}, KeyColumns: 1},
		},
		Ending: []table_definitions.EndingRows{{Table: "sessions", EndColumn: "expires_ms"}},
	}
}

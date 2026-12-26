// Package audit_log_tables defines the tables of the audit log in schild.db (contracts/audit.md
// section 4). The queries are in outbox: an entry goes into audit_outbox in the
// transaction of its change, and the running gateway moves it to audit.db afterwards.
package audit_log_tables

import "github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"

// Tables are the tables for the storage.
func Tables() table_definitions.TablesOfFeature {
	return table_definitions.TablesOfFeature{Name: "audit_log", Baseline: baseline}
}

// baseline never changes: a change is a migration.
//
// audit_state holds the name of the log and the numbers of its entries, audit_config a keyed
// digest per key of the configuration.
const baseline = `
CREATE TABLE audit_outbox (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  time_ms INTEGER NOT NULL,
  class TEXT NOT NULL,
  body BLOB NOT NULL
);
CREATE TABLE audit_state (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
CREATE TABLE audit_config (
  source TEXT NOT NULL,
  k TEXT NOT NULL,
  digest TEXT NOT NULL,
  PRIMARY KEY (source, k)
);
`

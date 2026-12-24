package store

// The audit log in schild.db (contracts/audit.md section 4). The rows belong to
// feature/audit_log/outbox: an entry goes into audit_outbox in the transaction of its change,
// and the running gateway moves it to audit.db afterwards.
//
// audit_state holds the name of the log and the numbers of its entries, audit_config a keyed
// digest per key of the configuration.

const auditMigration = `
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

// Package waf_tables defines the table of the decisions about rules (ADR-0004). The queries are
// in internal/registry.
package waf_tables

import (
	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
)

// Tables are the tables for the storage. There is one for every rule repository. A rule is
// disabled by a person or an agent (kind disabled, no version), or one version of an update is
// approved or rejected (one record per rule: the latest replaces the other). Rules disabled in
// the configuration are not stored.
func Tables() table_definitions.TablesOfFeature {
	return table_definitions.TablesOfFeature{
		Name: "waf",
		Baseline: `
CREATE TABLE rule_decisions (
  repository  TEXT NOT NULL,
  rule        TEXT NOT NULL,
  kind        TEXT NOT NULL,
  version     TEXT NOT NULL DEFAULT '',
  by          TEXT NOT NULL,
  token_id    TEXT NOT NULL DEFAULT '',
  token_label TEXT NOT NULL DEFAULT '',
  note        TEXT NOT NULL DEFAULT '',
  at          INTEGER NOT NULL,
  PRIMARY KEY (repository, rule, kind)
);
`,
		Shared: []table_definitions.SharedTable{
			{Name: "rule_decisions", Columns: []string{"repository", "rule", "kind", "version", "by", "token_id", "token_label", "note", "at"}, KeyColumns: 3},
		},
	}
}

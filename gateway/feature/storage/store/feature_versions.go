package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
)

// The tables of every feature have a version of their own (ADR-0011). tables_of_features holds
// it, together with what the clean-up deletes there: a build that lacks the feature leaves its
// tables alone, and still deletes what ended and what is about a client.

// firstVersionWithFeatures is the schema version from which on the features have versions of
// their own. In a file of an earlier version, versionsInOldFiles says which they are.
const firstVersionWithFeatures = 6

// featuresOfBuild are the tables of the features of this build. Tests replace it.
var featuresOfBuild = table_definitions.Registered

const tablesOfFeaturesMigration = `
CREATE TABLE tables_of_features (
  feature TEXT PRIMARY KEY,
  version INTEGER NOT NULL,
  clean_up TEXT NOT NULL,
  applied_ms INTEGER NOT NULL
);
`

// cleanUp is what the clean-up deletes in the tables of a feature.
type cleanUp struct {
	Ending   []table_definitions.EndingRows   `json:"ending,omitempty"`
	OfClient []table_definitions.RowsOfClient `json:"of_client,omitempty"`
}

func (c cleanUp) String() string {
	raw, _ := json.Marshal(c) // strings only
	return string(raw)
}

func cleanUpOf(tables table_definitions.TablesOfFeature) cleanUp {
	return cleanUp{Ending: tables.Ending, OfClient: tables.OfClient}
}

// versionsInOldFiles says which version the tables of a feature have in a file of schema version
// 1 to 5, when the file had one version for all tables. These files are history, so the list
// never changes, and no feature is added.
var versionsInOldFiles = map[string]struct {
	// byFile is the version of the tables, by the version of the file minus 1. 0: none yet.
	byFile  [5]int
	cleanUp cleanUp
}{
	"audit_log": {byFile: [5]int{0, 0, 1, 1, 1}},
	"behaviour": {byFile: [5]int{1, 2, 2, 2, 2}, cleanUp: cleanUp{
		Ending:   []table_definitions.EndingRows{{Table: "kept_blocks", EndColumn: "until_ms"}},
		OfClient: []table_definitions.RowsOfClient{{Table: "kept_blocks", ClientColumn: "client_key"}},
	}},
	"dashboard": {byFile: [5]int{1, 1, 1, 1, 1}, cleanUp: cleanUp{
		Ending: []table_definitions.EndingRows{{Table: "sessions", EndColumn: "expires_ms"}},
	}},
	"events": {byFile: [5]int{1, 1, 1, 1, 2}},
	"waf":    {byFile: [5]int{1, 1, 1, 1, 1}},
}

// querier is a database or a transaction.
type querier interface {
	QueryRow(string, ...any) *sql.Row
	Query(string, ...any) (*sql.Rows, error)
}

// featureVersions are the versions of the tables of the features in a file, also of those that
// this build lacks.
func featureVersions(q querier, version int, empty bool) (map[string]int, error) {
	versions := map[string]int{}
	switch {
	case empty || version < baselineVersion:
		return versions, nil
	case version < firstVersionWithFeatures:
		for name, old := range versionsInOldFiles {
			if v := old.byFile[version-1]; v > 0 {
				versions[name] = v
			}
		}
		return versions, nil
	}
	rows, err := q.Query(`SELECT feature, version FROM tables_of_features`)
	if err != nil {
		return nil, fmt.Errorf("store: versions of the features: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var v int
		if err := rows.Scan(&name, &v); err != nil {
			return nil, fmt.Errorf("store: versions of the features: %w", err)
		}
		versions[name] = v
	}
	return versions, rows.Err()
}

func versionOf(tables table_definitions.TablesOfFeature) int { return 1 + len(tables.Migrations) }

// refuseFeatures returns the error for a file whose tables of a feature are newer than this
// build knows.
func refuseFeatures(path string, s schemaState) error {
	for _, tables := range featuresOfBuild() {
		if have, latest := s.features[tables.Name], versionOf(tables); have > latest {
			return fmt.Errorf("store: in %s the tables of %s have version %d, this build of schild knows versions up to %d: the database was last used by a newer schild, or by a build with a newer %s. "+
				"Nothing was changed. Start that build again, or stop schild and put back the backup it made before its upgrade (%s, as %s without -wal and -shm files)",
				path, tables.Name, have, latest, tables.Name, backupPath(path, s.version), filepath.Base(path))
		}
	}
	return nil
}

// upgradeFeatures brings the tables of the features of this build to their newest version, and
// notes the versions of all. It returns how many steps it took. have are the versions in the
// file before, and from is the schema version of the file before (0: a new file).
func upgradeFeatures(tx *sql.Tx, path string, from int, have map[string]int, now int64) (steps int, err error) {
	if from > 0 && from < firstVersionWithFeatures {
		for name, version := range have {
			if err := noteFeature(tx, name, version, versionsInOldFiles[name].cleanUp, now); err != nil {
				return 0, err
			}
		}
	}
	for _, tables := range featuresOfBuild() {
		n, err := upgradeFeature(tx, tables, have[tables.Name])
		if err != nil {
			return 0, fmt.Errorf("store: upgrade of %s: %w", path, err)
		}
		if n == 0 {
			continue
		}
		if err := noteFeature(tx, tables.Name, versionOf(tables), cleanUpOf(tables), now); err != nil {
			return 0, err
		}
		steps += n
	}
	return steps, nil
}

// upgradeFeature runs the baseline of a feature that has no tables yet, and every migration
// above their version.
func upgradeFeature(tx *sql.Tx, tables table_definitions.TablesOfFeature, version int) (steps int, err error) {
	if version == 0 {
		if _, err := tx.Exec(tables.Baseline); err != nil {
			return 0, fmt.Errorf("the tables of %s could not be made: %w", tables.Name, err)
		}
		version = baselineVersion
		steps++
	}
	for i, m := range tables.Migrations[version-baselineVersion:] {
		if _, err := tx.Exec(m.SQL); err != nil {
			return 0, fmt.Errorf("the tables of %s to version %d (%s) failed: %w", tables.Name, version+i+1, m.Name, err)
		}
		steps++
	}
	return steps, nil
}

func noteFeature(tx *sql.Tx, name string, version int, c cleanUp, now int64) error {
	if _, err := tx.Exec(`INSERT INTO tables_of_features(feature, version, clean_up, applied_ms) VALUES(?, ?, ?, ?)
		ON CONFLICT(feature) DO UPDATE SET version = excluded.version, clean_up = excluded.clean_up, applied_ms = excluded.applied_ms`,
		name, version, c.String(), now); err != nil {
		return fmt.Errorf("store: version of %s: %w", name, err)
	}
	return nil
}

// noteCleanUps notes what the clean-up deletes for the features of this build, when that changed
// without a step.
func noteCleanUps(db *sql.DB) error {
	for _, tables := range featuresOfBuild() {
		c := cleanUpOf(tables).String()
		if _, err := db.Exec(`UPDATE tables_of_features SET clean_up = ? WHERE feature = ? AND clean_up != ?`, c, tables.Name, c); err != nil {
			return fmt.Errorf("store: clean-up of %s: %w", tables.Name, err)
		}
	}
	return nil
}

// absentFeatures are the features that have tables in the file and that this build lacks.
func absentFeatures(q querier) ([]table_definitions.TablesOfFeature, error) {
	rows, err := q.Query(`SELECT feature, clean_up FROM tables_of_features ORDER BY feature`)
	if err != nil {
		return nil, fmt.Errorf("store: tables of the features: %w", err)
	}
	defer rows.Close()
	present := map[string]bool{}
	for _, tables := range featuresOfBuild() {
		present[tables.Name] = true
	}
	var absent []table_definitions.TablesOfFeature
	for rows.Next() {
		var name, raw string
		if err := rows.Scan(&name, &raw); err != nil {
			return nil, fmt.Errorf("store: tables of the features: %w", err)
		}
		if present[name] {
			continue
		}
		var c cleanUp
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, fmt.Errorf("store: clean-up of %s: %w", name, err)
		}
		absent = append(absent, table_definitions.TablesOfFeature{Name: name, Ending: c.Ending, OfClient: c.OfClient})
	}
	return absent, rows.Err()
}

// readTables fills what the store knows about the tables of its file.
func (s *Store) readTables() error {
	names, err := tableNames(s.db)
	if err != nil {
		return err
	}
	s.tables = map[string]bool{}
	for _, name := range names {
		s.tables[name] = true
	}
	s.absent, err = absentFeatures(s.db)
	return err
}

func tableNames(q querier) ([]string, error) {
	rows, err := q.Query("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

package store

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
)

// The tables of the five features come from tables_test.go, as in the standard build.

// withFeatures makes a build of these features for one test.
func withFeatures(t *testing.T, features ...table_definitions.TablesOfFeature) {
	t.Helper()
	old := featuresOfBuild
	featuresOfBuild = func() []table_definitions.TablesOfFeature { return slices.Clone(features) }
	t.Cleanup(func() { featuresOfBuild = old })
}

// without are the features of the standard build except some.
func without(names ...string) []table_definitions.TablesOfFeature {
	return slices.DeleteFunc(table_definitions.Registered(), func(f table_definitions.TablesOfFeature) bool { return slices.Contains(names, f.Name) })
}

// notesOfThirdParty are the tables of a module that is not in this repository.
func notesOfThirdParty(migrations ...table_definitions.Migration) table_definitions.TablesOfFeature {
	return table_definitions.TablesOfFeature{
		Name:       "notes",
		Baseline:   `CREATE TABLE notes (id INTEGER PRIMARY KEY, client TEXT NOT NULL, until_ms INTEGER NOT NULL);`,
		Migrations: migrations,
		Shared:     []table_definitions.SharedTable{{Name: "notes", Columns: []string{"id", "client", "until_ms"}, KeyColumns: 1}},
		Ending:     []table_definitions.EndingRows{{Table: "notes", EndColumn: "until_ms"}},
		OfClient:   []table_definitions.RowsOfClient{{Table: "notes", ClientColumn: "client"}},
	}
}

var notesMigrations = []table_definitions.Migration{
	{Name: "text", SQL: `ALTER TABLE notes ADD COLUMN text TEXT NOT NULL DEFAULT '';`},
	{Name: "say_more", SQL: `UPDATE notes SET text = 'note ' || id;`},
}

// schemaOf is the SQL of every table, index and trigger of a file, by name.
func schemaOf(t *testing.T, path string) map[string]string {
	t.Helper()
	return rowsOf(t, path, `SELECT type || ' ' || name, coalesce(sql, '') FROM sqlite_master`)
}

func featuresIn(t *testing.T, path string) map[string]string {
	t.Helper()
	return rowsOf(t, path, `SELECT feature, version || ' ' || clean_up FROM tables_of_features`)
}

func rowsOf(t *testing.T, path, query string) map[string]string {
	t.Helper()
	db := openRaw(t, path)
	defer db.Close()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func openAtStart(t *testing.T, path string) {
	t.Helper()
	s, err := OpenMigrate(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func newFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "schild.db")
	openAtStart(t, path)
	return path
}

// A file of every earlier release ends up with the schema of a new file, and every step ran once
// on its data.
func TestOldFilesEndUpAsANewFile(t *testing.T) {
	fresh := newFile(t)
	want, features := schemaOf(t, fresh), featuresIn(t, fresh)
	for version := 1; version <= 5; version++ {
		t.Run(fmt.Sprint("version ", version), func(t *testing.T) {
			path := oldFile(t, version)
			sources := ",crs,local,"
			if version == 5 {
				sources = `["crs","local"]`
			}
			exec(t, path, fmt.Sprintf(`INSERT INTO incidents(incident, event_id, time_ms, ip, status, sources, count, first_ms, last_ms) VALUES('K7QM-4XWD', 'e', 1, '', 'blocked', '%s', 1, 1, 1);
				INSERT INTO kept_blocks(client_key, key_bits, net_class, source, level, duration_s, since_ms, until_ms) VALUES('203.0.113.7', 32, '', 'dashboard', 1, 60, 1, 2);
				INSERT INTO rule_decisions(repository, rule, kind, by, at) VALUES('crs', '942100', 'disabled', 'dashboard', 1);`, sources))
			if version >= 3 {
				exec(t, path, `INSERT INTO audit_state(k, v) VALUES('log', '0123456789abcdef')`)
			}
			if err := Check(path); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenForReading(path); !errors.Is(err, ErrNeedsUpgrade) {
				t.Fatalf("OpenForReading: %v", err)
			}
			if _, err := Open(path); !errors.Is(err, ErrNeedsUpgrade) {
				t.Fatalf("Open: %v", err)
			}
			openAtStart(t, path)
			if got := schemaOf(t, path); !maps.Equal(got, want) {
				t.Errorf("schema\n%v\nwant\n%v", got, want)
			}
			if got := featuresIn(t, path); !maps.Equal(got, features) {
				t.Errorf("features\n%v\nwant\n%v", got, features)
			}
			if got := rowsOf(t, path, `SELECT incident, sources FROM incidents`)["K7QM-4XWD"]; got != `["crs","local"]` {
				t.Errorf("sources %s", got)
			}
			if got := rowsOf(t, path, `SELECT client_key, own FROM kept_blocks`)["203.0.113.7"]; got != "-1" {
				t.Errorf("own %q", got)
			}
			if got := rowsOf(t, path, `SELECT rule, kind FROM rule_decisions`)["942100"]; got != "disabled" {
				t.Errorf("rule decision %q", got)
			}
			if got := rowsOf(t, path, `SELECT k, v FROM audit_state`)["log"]; version >= 3 && got != "0123456789abcdef" {
				t.Errorf("name of the audit log %q", got)
			}
			if v := userVersion(t, backupPath(path, version)); v != version {
				t.Errorf("backup of version %d, want %d", v, version)
			}
			// Nothing is left to do.
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			openAtStart(t, path)
			if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
				t.Errorf("the second start changed the file (%v)", err)
			}
		})
	}
}

// versionsInOldFiles says of behaviour and dashboard what their descriptions say.
func TestCleanUpOfOldFiles(t *testing.T) {
	for _, tables := range table_definitions.Registered() {
		if got, want := versionsInOldFiles[tables.Name].cleanUp.String(), cleanUpOf(tables).String(); got != want {
			t.Errorf("%s: %s, want %s", tables.Name, got, want)
		}
	}
}

// A build that lacks features converts an old file and leaves their tables as they are. The
// builds that have them later go on from there.
func TestOldFileInABuildWithoutFeatures(t *testing.T) {
	want := schemaOf(t, newFile(t))
	for version := 1; version <= 5; version++ {
		t.Run(fmt.Sprint("version ", version), func(t *testing.T) {
			path := oldFile(t, version)
			exec(t, path, `INSERT INTO incidents(incident, event_id, time_ms, ip, status, sources, count, first_ms, last_ms) VALUES('K7QM-4XWD', 'e', 1, '', 'blocked', '', 1, 1, 1)`)
			before := schemaOf(t, path)
			all := featuresOfBuild
			featuresOfBuild = func() []table_definitions.TablesOfFeature { return without("audit_log", "behaviour", "events") }
			t.Cleanup(func() { featuresOfBuild = all })
			openAtStart(t, path)
			after := schemaOf(t, path)
			for _, table := range []string{"table events", "table kept_blocks", "table audit_state"} {
				if after[table] != before[table] {
					t.Errorf("%s was changed to %q", table, after[table])
				}
			}
			featuresOfBuild = all
			openAtStart(t, path)
			if got := schemaOf(t, path); !maps.Equal(got, want) {
				t.Errorf("schema\n%v\nwant\n%v", got, want)
			}
		})
	}
}

// A new file has the tables of the build, and a feature that comes later brings its own at the
// next start of the gateway. Until then the commands say that the database needs an upgrade.
func TestFeatureComesLater(t *testing.T) {
	withFeatures(t, without("waf")...)
	path := newFile(t)
	if _, there := schemaOf(t, path)["table rule_decisions"]; there {
		t.Fatal("a build without waf made its table")
	}
	exec(t, path, `INSERT INTO kv(k, v) VALUES('x', 'y')`)
	withFeatures(t, table_definitions.Registered()...)
	if _, err := Open(path); !errors.Is(err, ErrNeedsUpgrade) || !strings.Contains(err.Error(), "waf") {
		t.Fatalf("Open: %v", err)
	}
	if _, err := OpenForReading(path); !errors.Is(err, ErrNeedsUpgrade) {
		t.Fatalf("OpenForReading: %v", err)
	}
	if err := Check(path); err != nil {
		t.Fatal(err)
	}
	if _, there := schemaOf(t, path)["table rule_decisions"]; there {
		t.Fatal("a command made the table")
	}
	openAtStart(t, path)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.HasTable("rule_decisions") {
		t.Fatal("no table after the start")
	}
	if got := rowsOf(t, path, `SELECT k, v FROM kv`)["x"]; got != "y" {
		t.Fatalf("kv lost its row: %q", got)
	}
	if v := userVersion(t, backupPath(path, latestVersion())); v != latestVersion() {
		t.Fatalf("backup of version %d", v)
	}
}

// The tables of a module of a third party are made, changed, shared, cleaned and erased like
// those of this repository.
func TestTablesOfAThirdParty(t *testing.T) {
	withFeatures(t, append(without(), notesOfThirdParty())...)
	path := newFile(t)
	exec(t, path, fmt.Sprintf(`INSERT INTO notes(id, client, until_ms) VALUES(1, '203.0.113.7', 1), (2, '203.0.113.7', %[1]d), (3, '203.0.113.8', %[1]d)`, Millis(time.Now().Add(time.Hour))))

	withFeatures(t, append(without(), notesOfThirdParty(notesMigrations...))...)
	openAtStart(t, path)
	if got := rowsOf(t, path, `SELECT id, text FROM notes`); !maps.Equal(got, map[string]string{"1": "note 1", "2": "note 2", "3": "note 3"}) {
		t.Fatalf("rows after two steps: %v", got)
	}
	fresh := newFile(t)
	if got, want := schemaOf(t, path), schemaOf(t, fresh); !maps.Equal(got, want) {
		t.Fatalf("schema\n%v\nwant\n%v", got, want)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(SharedTables(), "notes") || SharedKeyColumns("notes") != 1 {
		t.Error("the table is not shared")
	}
	if dump, err := s.DumpShared(t.Context(), "notes"); err != nil || !strings.Contains(string(dump), "203.0.113.8") {
		t.Errorf("dump %s (%v)", dump, err)
	}
	s.Close()

	// A build that lacks the module still ends its rows and forgets a client.
	withFeatures(t, without()...)
	if s, err = OpenMigrate(path, nil); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DumpShared(t.Context(), "notes"); err == nil {
		t.Error("a build without the module shares its table")
	}
	if _, err := s.ApplyRetention(t.Context(), time.Now(), Retention{RawIPDays: 1, EventsDays: 1, SummariesDays: 1}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteDecisionsAbout(t.Context(), "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if got := rowsOf(t, path, `SELECT id, client FROM notes`); !maps.Equal(got, map[string]string{"3": "203.0.113.8"}) {
		t.Errorf("rows after the clean-up: %v", got)
	}
}

// A failed step of a feature leaves the file as it was, the steps of the others included.
func TestFailedStepOfAFeature(t *testing.T) {
	path := oldFile(t, 4)
	before := schemaOf(t, path)
	withFeatures(t, append(without(), notesOfThirdParty(table_definitions.Migration{Name: "broken", SQL: `UPDATE no_such_table SET x = 1`}))...)
	_, err := OpenMigrate(path, nil)
	if err == nil {
		t.Fatal("opened")
	}
	for _, want := range []string{"notes", "broken", "unchanged", backupPath(path, 4)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if after := schemaOf(t, path); !maps.Equal(after, before) || userVersion(t, path) != 4 {
		t.Errorf("the file changed: %v", after)
	}
}

// Tables of a feature that are newer than this build are refused by every way of opening, with
// the name of the feature. A build that lacks the feature is not concerned.
func TestNewerFeatureRefused(t *testing.T) {
	withFeatures(t, notesOfThirdParty(notesMigrations...))
	path := newFile(t)
	withFeatures(t, notesOfThirdParty(notesMigrations[0]))
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || errors.Is(err, ErrNeedsUpgrade) || !strings.Contains(err.Error(), "notes") || !strings.Contains(err.Error(), "newer schild") || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err := Open(path)
	refused("Open", err)
	_, err = OpenMigrate(path, nil)
	refused("OpenMigrate", err)
	_, err = OpenForReading(path)
	refused("OpenForReading", err)
	refused("Check", Check(path))
	withFeatures(t)
	openAtStart(t, path)
}

// The clean-up and the erasure of a file without any table of a feature do what there is to do.
func TestCleanUpWithoutFeatures(t *testing.T) {
	withFeatures(t)
	s, err := Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB().Exec(`INSERT INTO exceptions(ip, sources, expires_ms) VALUES('203.0.113.7', '[]', 1), ('203.0.113.8', '[]', ?)`, Millis(time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	res, err := s.ApplyRetention(t.Context(), time.Now(), Retention{RawIPDays: 1, EventsDays: 1, SummariesDays: 1, MaxSizeMB: 1}, nil)
	if err != nil || res.Deleted != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	if _, err := s.DeleteDecisionsAbout(t.Context(), "203.0.113.8"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM exceptions`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d exceptions left (%v)", left, err)
	}
}

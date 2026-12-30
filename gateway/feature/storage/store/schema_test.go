package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// Open creates a new or empty file with the schema and its version and
// opens it again; a database with tables of a pre-release build (no schema
// version) is refused with the path in the error and left unchanged. The
// upgrades between releases are in migrate_test.go (ADR-0011).
func TestSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schild.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var v int
	if err := s.DB().QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != latestVersion() {
		t.Fatalf("user_version %d (%v)", v, err)
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	s.Close()

	for _, migrate := range []bool{false, true} {
		old := filepath.Join(t.TempDir(), "schild.db")
		db, err := sql.Open("sqlite", "file:"+old)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE incidents (incident TEXT PRIMARY KEY, event_id TEXT NOT NULL, time_ms INTEGER NOT NULL);
			INSERT INTO incidents VALUES('K7QM-4XWD', 'e', 1793016000000);`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		s, err := openDB(old, migrate, nil)
		if err == nil {
			s.Close()
			t.Fatalf("migrate %v: opened", migrate)
		}
		if !strings.Contains(err.Error(), old) || !strings.Contains(err.Error(), "pre-release") || !strings.Contains(err.Error(), "move the file away") {
			t.Fatalf("migrate %v: %v", migrate, err)
		}
		db, _ = sql.Open("sqlite", "file:"+old)
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("migrate %v: %d tables after the refusal (%v)", migrate, n, err)
		}
		db.Close()
		if m, _ := filepath.Glob(old + ".backup*"); len(m) > 0 {
			t.Fatalf("migrate %v: backup of a refused database: %v", migrate, m)
		}
	}
}

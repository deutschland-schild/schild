package stored_events_test

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/impl/events_tables"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// An incident of an earlier version names the same sources after the upgrade.
func TestSourcesOfEarlierIncidents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schild.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	want := map[string]decisions.Sources{
		"AAAA-AAA1": {},
		"AAAA-AAA2": {decisions.CRS},
		"AAAA-AAA3": {decisions.CrowdSec("60000000"), decisions.Local},
		"AAAA-AAA4": {decisions.NewSource("odd", `a"b\c`)},
	}
	for incident, column := range map[string]string{"AAAA-AAA1": "", "AAAA-AAA2": ",crs,", "AAAA-AAA3": ",crowdsec:60000000,local,", "AAAA-AAA4": `,odd:a"b\c,`} {
		if _, err := s.DB().Exec(`INSERT INTO incidents(incident, event_id, time_ms, ip, status, sources, count, first_ms, last_ms) VALUES(?, 'e', 1, '', 'blocked', ?, 1, 1, 1)`, incident, column); err != nil {
			t.Fatal(err)
		}
	}
	migrate(t, s.DB())
	for incident, sources := range want {
		in, err := stored_events.GetIncident(t.Context(), s, decisions.IncidentOfRecord(incident))
		if err != nil || !slices.Equal(in.Sources, sources) {
			t.Errorf("%s: %+v (%v), want %v", incident, in, err, sources)
		}
	}
}

func migrate(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(events_tables.SourcesAsJSONMigration); err != nil {
		t.Fatal(err)
	}
}

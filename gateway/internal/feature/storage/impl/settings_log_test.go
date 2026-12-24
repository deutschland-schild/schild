package impl

import (
	"context"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// A start and each change of a setting have one entry in the log of settings. A reload that
// changes nothing has none.
func TestLogOfSettings(t *testing.T) {
	core := testCore(t)
	site := config.Site{Mode: "observe", Retention: config.Retention{RawIPDays: 7, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90}}
	core.Started = time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	core.Config = func() *config.Site { return &site }
	state := openState(t, core)
	defer func() { _ = state.Destruct() }()
	state.core.UpdateSettings = func(_ context.Context, update func(*config.Site) error) error {
		file := config.Site{Mode: "observe", Retention: config.Retention{RawIPDays: 7, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90}}
		if err := update(&file); err != nil {
			return err
		}
		state.ChangeSettings(&file)
		site = file
		return nil
	}
	entries := func() int {
		t.Helper()
		changes, err := state.database.ConfigChanges(t.Context(), time.Time{}, time.Now().Add(time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(changes)
	}
	state.RecordSettings(t.Context()) // before the first config runs there is nothing to note
	service := NewStorageService(state)
	if err := test_config.Load(t, service); err != nil {
		t.Fatal(err)
	}
	service.Start()
	defer service.Stop()
	first, err := state.database.LastConfigChange(t.Context())
	if err != nil || !first.Time.Equal(core.Started) || first.ModeTo != "observe" || first.ModeFrom != "" {
		t.Fatalf("the start: %+v %v", first, err)
	}
	service.RecordSettings(t.Context())
	if n := entries(); n != 1 {
		t.Errorf("%d entries, and no setting changed", n)
	}
	days := 3
	if err := service.ChangeRetention(t.Context(), retention.RetentionRuntimeConfig{RawIPDays: &days}); err != nil {
		t.Fatal(err)
	}
	if n := entries(); n != 2 || site.Retention.RawIPDays != days {
		t.Errorf("%d entries, addresses are kept %d days", n, site.Retention.RawIPDays)
	}
	days = 999
	if err := service.ChangeRetention(t.Context(), retention.RetentionRuntimeConfig{RawIPDays: &days}); err == nil || entries() != 2 || site.Retention.RawIPDays != 3 {
		t.Errorf("a value that is not allowed: %v, %d entries, %+v", err, entries(), site.Retention)
	}
}

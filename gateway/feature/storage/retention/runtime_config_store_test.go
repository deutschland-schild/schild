package retention_test

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

var (
	file     = retention.RetentionConfig{MaxSizeMB: 100}
	defaults = retention.RetentionInForce{RawIPDays: 14, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90}
)

func openStore(t *testing.T, stored map[string]string) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for key, value := range stored {
		if err := st.Put(t.Context(), key, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func storedUnder(t *testing.T, st *store.Store, key string) string {
	t.Helper()
	raw, err := st.Get(t.Context(), key)
	if err != nil && err != store.ErrNotFound {
		t.Fatal(err)
	}
	return string(raw)
}

// An update must not fall back to the config file: it could delete events the operator
// wanted to keep, or keep addresses longer than they allowed.
func TestLoadTakesOverWhatAnOlderVersionStored(t *testing.T) {
	const overlay = `{"retention":{"raw_ip_days":3,"summaries_days":200},"rules":{"crs":{"state":"off"}}}`
	for name, c := range map[string]struct {
		stored     map[string]string
		want       retention.RetentionInForce
		wantStored string
		notApplied bool
	}{
		"nothing stored": {nil, defaults, "", false},
		"the first start": {map[string]string{retention.SharedOverlayKey: overlay},
			retention.RetentionInForce{RawIPDays: 3, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 200}, `{"raw_ip_days":3,"summaries_days":200}`, false},
		"a later start": {map[string]string{retention.SharedOverlayKey: overlay, retention.StoreKey: `{"events_days":30}`},
			retention.RetentionInForce{RawIPDays: 14, EventsDays: 30, MaxSizeMB: 100, SummariesDays: 90}, `{"events_days":30}`, false},
		"no part of the retention": {map[string]string{retention.SharedOverlayKey: `{"rules":{"crs":{"state":"off"}}}`}, defaults, "", false},
		"an old value not valid":   {map[string]string{retention.SharedOverlayKey: `{"retention":{"raw_ip_days":999}}`}, defaults, "", true},
		"a value not valid":        {map[string]string{retention.StoreKey: `{"raw_ip_days":999}`}, defaults, `{"raw_ip_days":999}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			st := openStore(t, c.stored)
			if err := retention.CheckStored(t.Context(), st); (err != nil) != c.notApplied {
				t.Errorf("before the start: %v", err)
			}
			var log bytes.Buffer
			s := retention.LoadRuntimeConfig(t.Context(), st, slog.New(slog.NewTextHandler(&log, nil)))
			if got := s.EffectiveConfig(file); got != c.want {
				t.Errorf("%+v, want %+v", got, c.want)
			}
			if s.NotApplied() != c.notApplied || strings.Contains(log.String(), "NOT applied") != c.notApplied {
				t.Errorf("not applied: %v, want %v, log %q", s.NotApplied(), c.notApplied, log.String())
			}
			if got := storedUnder(t, st, retention.StoreKey); got != c.wantStored {
				t.Errorf("stored %s, want %s", got, c.wantStored)
			}
			if got := storedUnder(t, st, retention.SharedOverlayKey); got != c.stored[retention.SharedOverlayKey] {
				t.Errorf("the old value is %s now", got)
			}
		})
	}
}

func TestChangeStoresOnlyWhatPeopleSet(t *testing.T) {
	st := openStore(t, map[string]string{retention.StoreKey: `{"events_days":30}`})
	audit := outbox.ForStore(t.Context(), st, "gw-1")
	s := retention.LoadRuntimeConfig(t.Context(), st, slog.New(slog.DiscardHandler))
	ctx := audit_log.WithOrigin(context.Background(), audit_log.Origin{Operation: "dashboard:updateSettings", Actor: audit_log.Dashboard("admin", "0a1b2c3d")})

	days, tooMany := 5, 31
	if err := s.Change(ctx, audit, file, retention.RetentionRuntimeConfig{RawIPDays: &tooMany}); err == nil {
		t.Error("31 days for addresses are not refused")
	}
	if got := storedUnder(t, st, retention.StoreKey); got != `{"events_days":30}` {
		t.Errorf("a refused change stored %s", got)
	}
	if err := s.Change(ctx, audit, file, retention.RetentionRuntimeConfig{RawIPDays: &days}); err != nil {
		t.Fatal(err)
	}
	if got := storedUnder(t, st, retention.StoreKey); got != `{"raw_ip_days":5,"events_days":30}` {
		t.Errorf("stored %s", got)
	}
	if got := s.EffectiveConfig(file); got.RawIPDays != 5 || got.EventsDays != 30 || got.SummariesDays != 90 {
		t.Errorf("in force: %+v", got)
	}
	var entries int
	var body string
	if err := st.DB().QueryRow(`SELECT COUNT(*), MAX(body) FROM audit_outbox`).Scan(&entries, &body); err != nil || entries != 1 || !strings.Contains(body, `"settings.set"`) {
		t.Errorf("%d audit entries, want 1 for the change that was made (%v)", entries, err)
	}
}

func TestTakeFromGroup(t *testing.T) {
	st := openStore(t, map[string]string{retention.StoreKey: `{"events_days":30}`})
	s := retention.LoadRuntimeConfig(t.Context(), st, slog.New(slog.DiscardHandler))
	for _, c := range []struct {
		name, old, value string
		taken            bool
		eventsDays       int
	}{
		{"not valid", `{"events_days":30}`, `{"events_days":91}`, false, 30},
		{"changed here meanwhile", `{"events_days":29}`, `{"events_days":31}`, false, 30},
		{"a change", `{"events_days":30}`, `{"events_days":31}`, true, 31},
		{"nothing changed any more", `{"events_days":31}`, `{}`, true, 14},
	} {
		if err := s.TakeFromGroup(t.Context(), []byte(c.old), []byte(c.value)); (err == nil) != c.taken {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := s.EffectiveConfig(file).EventsDays; got != c.eventsDays {
			t.Errorf("%s: %d days, want %d", c.name, got, c.eventsDays)
		}
	}
}

package impl

import (
	"log/slog"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// TestInstalledAtIsTheFirstStart: the first start of a data directory notes when it was, and
// a later one keeps that.
func TestInstalledAtIsTheFirstStart(t *testing.T) {
	core := modules.SchildCore{DataDir: t.TempDir(), Log: slog.New(slog.DiscardHandler), Config: func() *config.Site { return &config.Site{} }}
	open := func() *StorageState {
		s, err := OpenStorageState(core)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Destruct() })
		return s
	}
	first := open()
	if ago := time.Since(first.database.InstalledAt(t.Context())); ago < 0 || ago > time.Minute {
		t.Fatalf("installed %v ago, want now", ago)
	}
	before := time.Date(2026, 9, 30, 10, 0, 0, 0, time.UTC)
	if err := first.database.SetInstalledAt(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	if err := first.Destruct(); err != nil {
		t.Fatal(err)
	}
	if at := open().database.InstalledAt(t.Context()); !at.Equal(before) {
		t.Errorf("after a restart installed at %v, want %v", at, before)
	}
}

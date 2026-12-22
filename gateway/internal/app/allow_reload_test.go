package app

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

// An entry that is stored while a reload reads the entries has to reach
// the matcher with the next look of the loop "allowlist-reload". The
// reload used to read the version after the entries: it then held the
// version of the new entry without the entry, and the loop saw no change.
func TestAllowEntryStoredDuringAReloadIsLoaded(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a := &App{Store: st, Allow: allowlist.New(), log: slog.New(slog.DiscardHandler)}
	a.cfg.Store(&config.Site{})
	ctx := t.Context()
	add := func(ip string) {
		t.Helper()
		e := &store.AllowEntry{IP: ip, Label: "test", Level: allowlist.NoBlock, Expires: "never", CreatedAt: time.Now(), Source: "dashboard"}
		if err := st.AddAllow(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	listed := func(ip string) bool {
		lvl, _ := a.Allow.Match(netip.MustParseAddr(ip), time.Now())
		return lvl != ""
	}
	add("203.0.113.66")
	old := allowListed
	allowListed = func() { allowListed = old; add("203.0.113.67") }
	t.Cleanup(func() { allowListed = old })
	if err := a.ReloadAllow(ctx); err != nil {
		t.Fatal(err)
	}
	if !listed("203.0.113.66") {
		t.Fatal("the entry stored before the reload is not in the matcher")
	}
	// What the loop does at its next look.
	if v := st.AllowVersion(ctx); v != a.allowVersion.Load() {
		if err := a.ReloadAllow(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !listed("203.0.113.67") {
		t.Fatal("the entry stored during the reload never reached the matcher")
	}
}

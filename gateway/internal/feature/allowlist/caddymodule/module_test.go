package caddymodule

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

type noBlocks struct{}

func (noBlocks) EndBlocksOf(func(netip.Addr) bool) {}

// The configs of a gateway share one list as long as one of them is there, and
// a gateway that starts later on the same database reads its own.
func TestConfigsShareTheList(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	core := modules.Core{Store: st, Log: slog.New(slog.DiscardHandler), Started: time.Now(), BehaviourBlocks: noBlocks{},
		Config: func() *config.Site { return &config.Site{} }}
	newConfig := func() (*AllowlistModule, *allowlist.AllowlistState) {
		t.Helper()
		m := new(AllowlistModule)
		r, err := m.New(context.Background(), core)
		if err != nil {
			t.Fatal(err)
		}
		return m, r.(*allowlist.Service).AllowlistState
	}
	end := func(m *AllowlistModule) {
		t.Helper()
		if err := m.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	first, l := newConfig()
	second, l2 := newConfig()
	end(first)
	third, l3 := newConfig()
	if l2 != l || l3 != l {
		t.Error("a reload made a new list")
	}
	end(second)
	end(third)
	later, l4 := newConfig()
	if l4 == l {
		t.Error("the list outlived its gateway")
	}
	end(later)
	end(new(AllowlistModule)) // of a config that was refused before New
}

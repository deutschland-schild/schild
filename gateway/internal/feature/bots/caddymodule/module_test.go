package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
)

// Two configs at the same time, as during a reload, share what the gateway
// learned over the network; when the last one is gone, so is that.
func TestLearnedLivesAsLongAsAConfig(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	core := modules.SchildCore{Store: st, Config: func() *config.Site { return new(config.Site) }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func() (*BotsModule, *bots.BotsState) {
		t.Helper()
		m := new(BotsModule)
		s, err := m.Build(t.Context(), core)
		if err != nil {
			t.Fatal(err)
		}
		return m, s.(*bots.Service).Learned()
	}
	end := func(m *BotsModule) {
		t.Helper()
		if err := m.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	first, a := load()
	second, b := load()
	if a != b {
		t.Error("a second config has to learn everything again")
	}
	end(first)
	third, c := load()
	if c != b {
		t.Error("what is learned left with the first config")
	}
	end(second)
	end(third)
	fourth, d := load()
	defer end(fourth)
	if d == a {
		t.Error("what is learned outlived the last config")
	}
	// Caddy cleans up a module whose config was refused before Build ran too.
	end(new(BotsModule))
}

// The catalogue and its contract number the results of Verify alike.
func TestSameVerification(t *testing.T) {
	for own, contract := range map[uint8]uint8{bots.VerNone: modules.BotNone, bots.VerVerified: modules.BotVerified, bots.VerClaimed: modules.BotClaimed,
		bots.VerMismatch: modules.BotMismatch, bots.VerUnknownStale: modules.BotUnknownStale} {
		if own != contract {
			t.Errorf("%s is %d, and %d in core/modules", bots.VerificationName(own), own, contract)
		}
	}
}

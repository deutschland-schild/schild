package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Two configs at the same time, as during a reload, share what the gateway
// learned over the network; when the last one is gone, so is that.
func TestLearnedLivesAsLongAsAConfig(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Store: st, Config: func() *config.Site { return new(config.Site) }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func() (end func(), state *impl.BotsState) {
		t.Helper()
		c, end := test_config.New(t, core)
		s, err := new(BotsServiceFactory).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return end, s.(*impl.BotsService).State()
	}
	endFirst, a := load()
	endSecond, b := load()
	if a != b {
		t.Error("a second config has to learn everything again")
	}
	endFirst()
	endThird, c := load()
	if c != b {
		t.Error("what is learned left with the first config")
	}
	endSecond()
	endThird()
	endFourth, d := load()
	defer endFourth()
	if d == a {
		t.Error("what is learned outlived the last config")
	}
}

// The catalogue and its contract number the results of Verify alike.
func TestSameVerification(t *testing.T) {
	for own, contract := range map[uint8]uint8{impl.VerificationNone: bots.BotNone, impl.VerificationVerified: bots.BotVerified, impl.VerificationClaimed: bots.BotClaimed,
		impl.VerificationMismatch: bots.BotMismatch, impl.VerificationUnknownStale: bots.BotUnknownStale} {
		if own != contract {
			t.Errorf("%s is %d, and %d in core/modules", impl.VerificationName(own), own, contract)
		}
	}
}

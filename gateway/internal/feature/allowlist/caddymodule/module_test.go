package caddymodule

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
)

// The configs of a gateway share one list as long as one of them is there, and
// a gateway that starts later on the same database reads its own.
func TestConfigsShareTheList(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	core := modules.SchildCore{Store: st, Log: slog.New(slog.DiscardHandler), Started: time.Now(), Services: func() []modules.SchildService { return nil },
		Config: func() *config.Site { return &config.Site{} }}
	newConfig := func() (end func(), state *allowlist.AllowlistState) {
		t.Helper()
		c, end := test_config.New(t, core)
		r, err := new(AllowlistServiceFactory).Build(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		return end, r.(*allowlist.AllowlistService).AllowlistState
	}
	endFirst, l := newConfig()
	endSecond, l2 := newConfig()
	endFirst()
	endThird, l3 := newConfig()
	if l2 != l || l3 != l {
		t.Error("a reload made a new list")
	}
	endSecond()
	endThird()
	endLater, l4 := newConfig()
	if l4 == l {
		t.Error("the list outlived its gateway")
	}
	endLater()
}

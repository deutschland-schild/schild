package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
)

// Two configs at the same time, as during a reload, share the state, not the
// database. Another gateway has its own. When the last one is gone,
// so is the state.
func TestStateLivesAsLongAsAConfig(t *testing.T) {
	site := &config.Site{Geo: config.Geo{DBPath: filepath.Join(t.TempDir(), "geo.mmdb"), Provider: config.GeoDBIP}}
	if err := impl.WriteFixture(site.Geo.DBPath); err != nil {
		t.Fatal(err)
	}
	core := modules.SchildCore{Store: new(store.Store), Config: func() *config.Site { return site }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func(gateway *store.Store) (end func(), service *impl.GeoService) {
		t.Helper()
		gatewayCore := core
		gatewayCore.Store = gateway
		c, end := test_config.New(t, gatewayCore)
		s, err := new(GeoServiceFactory).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return end, s.(*impl.GeoService)
	}
	uses := func(want int) {
		t.Helper()
		if n := geoStates.References(core.Store); n != want {
			t.Errorf("%d configs hold the state, want %d", n, want)
		}
	}
	endFirst, a := load(core.Store)
	endSecond, b := load(core.Store)
	if a.GeoDatabase == b.GeoDatabase {
		t.Error("two configs have one database")
	}
	endOther, _ := load(new(store.Store))
	uses(2)
	endOther()
	uses(2)
	endFirst()
	uses(1)
	endSecond()
	uses(0)
}

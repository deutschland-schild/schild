package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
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
	load := func() (*GeoServiceFactory, *impl.GeoService) {
		t.Helper()
		m := new(GeoServiceFactory)
		s, err := m.Build(t.Context(), core)
		if err != nil {
			t.Fatal(err)
		}
		return m, s.(*impl.GeoService)
	}
	uses := func(want int) {
		t.Helper()
		if n, _ := geoStates.References(core.Store); n != want {
			t.Errorf("%d configs hold the state, want %d", n, want)
		}
	}
	end := func(m *GeoServiceFactory) {
		t.Helper()
		if err := m.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	first, a := load()
	second, b := load()
	if a.GeoDatabase == b.GeoDatabase {
		t.Error("two configs have one database")
	}
	otherGateway := core
	otherGateway.Store = new(store.Store)
	other := new(GeoServiceFactory)
	if _, err := other.Build(t.Context(), otherGateway); err != nil {
		t.Fatal(err)
	}
	uses(2)
	end(other)
	uses(2)
	end(first)
	uses(1)
	end(second)
	uses(0)
	// Caddy cleans up a module whose config was refused before Build ran too.
	end(new(GeoServiceFactory))
}

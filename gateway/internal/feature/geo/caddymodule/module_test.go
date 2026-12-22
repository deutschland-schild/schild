package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
)

// Two configs at the same time, as during a reload, share the state of the
// directory they download into, not the database. When the last one is gone,
// so is the state.
func TestStateLivesAsLongAsAConfig(t *testing.T) {
	site := &config.Site{Geo: config.Geo{DBPath: filepath.Join(t.TempDir(), "geo.mmdb"), Provider: config.GeoDBIP}}
	if err := geo.WriteFixture(site.Geo.DBPath); err != nil {
		t.Fatal(err)
	}
	core := modules.SchildCore{Config: func() *config.Site { return site }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func() (*GeoModule, *geo.Service) {
		t.Helper()
		m := new(GeoModule)
		s, err := m.Build(t.Context(), core)
		if err != nil {
			t.Fatal(err)
		}
		return m, s.(*geo.Service)
	}
	uses := func(want int) {
		t.Helper()
		if n, _ := directories.References(geo.ProviderDir(site.Geo)); n != want {
			t.Errorf("%d configs hold the state, want %d", n, want)
		}
	}
	end := func(m *GeoModule) {
		t.Helper()
		if err := m.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	first, a := load()
	second, b := load()
	if a.DB == b.DB {
		t.Error("two configs have one database")
	}
	uses(2)
	end(first)
	uses(1)
	end(second)
	uses(0)
	// Caddy cleans up a module whose config was refused before Build ran too.
	end(new(GeoModule))
}

package caddymodule

import (
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
)

// Two configs at the same time, as during a reload, have the same routes and the
// same locks around them. The next start after the last config reads anew.
func TestRoutesLiveAsLongAsAConfig(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	load := func() (*DynamicRoutesModule, *dynamic_routes.DynamicRoutesState) {
		t.Helper()
		m := new(DynamicRoutesModule)
		s, err := m.Build(t.Context(), modules.SchildCore{Store: st})
		if err != nil {
			t.Fatal(err)
		}
		return m, s.(*dynamic_routes.Service).DynamicRoutesState
	}
	end := func(m *DynamicRoutesModule) {
		t.Helper()
		if err := m.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	first, a := load()
	second, b := load()
	if a != b {
		t.Error("a second config has routes of its own")
	}
	end(first)
	third, c := load()
	if c != a {
		t.Error("the routes ended with the first config")
	}
	end(second)
	end(third)
	fourth, d := load()
	defer end(fourth)
	if d == a {
		t.Error("the routes outlived the last config")
	}
	// Caddy cleans up a module whose config was refused before Build ran too.
	end(new(DynamicRoutesModule))
}

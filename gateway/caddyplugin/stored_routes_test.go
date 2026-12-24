//go:build !release

package caddyplugin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// storeRoutes writes all into the schild.db of a gateway that does not run.
func (s *ingressSite) storeRoutes(all ...routes.Route) {
	s.t.Helper()
	database, err := store.Open(storage.DatabasePath(s.dir))
	if err != nil {
		s.t.Fatal(err)
	}
	defer database.Close()
	var rows []store.DynamicRoute
	for _, r := range all {
		raw, err := json.Marshal(r)
		if err != nil {
			s.t.Fatal(err)
		}
		rows = append(rows, store.DynamicRoute{ID: r.ID, Route: raw})
	}
	if err := database.ReplaceDynamicRoutes(s.t.Context(), rows); err != nil {
		s.t.Fatal(err)
	}
}

// Only the operator leaves a website without schild, in the Caddyfile. A call that asks for
// it is refused and says so. A stored route that does is not served, and it stops neither a
// start nor a reload nor another route.
func TestARouteWithoutSchildIsNotServed(t *testing.T) {
	off := false
	s := writeIngress(t, "a.example.test")
	open := s.route("open.example.test")
	open.Schild = &off
	s.storeRoutes(open, s.route("b.example.test"))
	s.start(s.dir)
	s.serves("a.example.test", "b.example.test")
	if code, body := doHost(t, "open.example.test", s.addr, "/", ""); body == "app ok" {
		t.Errorf("the route without schild answers %d %q", code, body)
	}

	other := s.route("c.example.test")
	other.Schild = &off
	if err := s.putRoute(t.Context(), other); err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "schild: false") {
		t.Errorf("the call: %v", err)
	}
	if err := s.reload(); err != nil {
		t.Errorf("a reload: %v", err)
	}
	if err := s.putRoute(t.Context(), s.route("d.example.test")); err != nil {
		t.Errorf("another route: %v", err)
	}
	s.serves("a.example.test", "b.example.test", "d.example.test")
	if err := s.deleteRoute(t.Context(), open.ID); err != nil {
		t.Errorf("the removal: %v", err)
	}
}

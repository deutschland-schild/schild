//go:build !release

package caddyplugin

import (
	"encoding/json"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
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

// A route that another gateway of the group set can lie on a port that only the Caddyfile of
// that gateway opens. This one starts without it, says so and opens no port: its own websites
// and its other routes are served. A reload is refused until the route is gone or the
// Caddyfile opens the port.
func TestAStartWithARouteOnAnotherPort(t *testing.T) {
	s := writeIngress(t, "a.example.test")
	other := testport.Free(t)
	_, port, _ := net.SplitHostPort(other)
	foreign := s.route("m.example.test")
	foreign.Hosts = []string{"m.example.test:" + port}
	s.storeRoutes(s.route("b.example.test"), foreign, s.route("z.example.test"))
	s.writeSettings()
	body, err := os.ReadFile(s.caddyfile)
	if err != nil {
		t.Fatal(err)
	}
	_, warnings, err := caddyconfig.GetAdapter("schild").Adapt(body, map[string]any{"filename": s.caddyfile})
	if err != nil || !slices.ContainsFunc(warnings, func(w caddyconfig.Warning) bool { return strings.Contains(w.Message, "m.example.test") }) {
		t.Errorf("the start does not name the route: %v, %v", warnings, err)
	}

	s.start(s.dir)
	s.serves("a.example.test", "b.example.test", "z.example.test")
	for _, host := range []string{"a.example.test", "b.example.test", "z.example.test"} {
		if code, body := doHost(t, host, s.addr, "/", ""); body != "app ok" {
			t.Errorf("%s answers %d %q", host, code, body)
		}
	}
	if c, err := net.Dial("tcp", other); err == nil {
		_ = c.Close()
		t.Error("the port of the route is open")
	}

	if err := s.reload(); err == nil || !strings.Contains(err.Error(), "until they are gone") {
		t.Errorf("a reload with the route: %v", err)
	}
	if err := s.deleteRoute(t.Context(), foreign.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.reload(); err != nil {
		t.Errorf("a reload without the route: %v", err)
	}
	s.serves("a.example.test", "b.example.test", "z.example.test")
}

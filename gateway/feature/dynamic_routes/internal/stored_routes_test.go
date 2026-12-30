package internal

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
)

// A route without schild that is stored is held and named in the log, and neither a start nor
// the running gateway loads it. It holds no host against another route.
func TestAStoredRouteWithoutSchildIsNamed(t *testing.T) {
	off := false
	open, other := testRoute("a-open", "http://127.0.0.1:1"), testRoute("b", "http://127.0.0.1:1")
	open.Schild, open.Hosts = &off, other.Hosts
	all, clocks := []routes.Route{open, other}, map[string]uint64{"a-open": 1, "b": 2}
	rows, err := tableOf(all, clocks)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := startService(t)
	var log bytes.Buffer
	s.core.Log = slog.New(slog.NewTextHandler(&log, nil))
	if err := s.database.ReplaceDynamicRoutes(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	if _, held, err := s.Get("a-open"); !held || err != nil {
		t.Errorf("held %v, %v", held, err)
	}
	if text := log.String(); !strings.Contains(text, "schild: false") || !strings.Contains(text, "id=a-open") {
		t.Errorf("the log does not name it: %s", text)
	}
	if load, lost := resolved(all, clocks, nil); len(load) != 1 || load[0] != "b" || len(lost) > 0 {
		t.Errorf("the running gateway loads %v, without %v", load, lost)
	}
	if text, err := CaddyfileOfStoredRoutes(s.core.DataDir); err != nil || text != routes.RenderCaddyfile([]routes.Route{other}) {
		t.Errorf("a start serves %q, %v", text, err)
	}
}

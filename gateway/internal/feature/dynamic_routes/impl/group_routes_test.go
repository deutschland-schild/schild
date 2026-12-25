package impl

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func testRoute(id, upstream string) routes.Route {
	return routes.Route{ID: id, Hosts: []string{id + ".example"}, Upstreams: []string{upstream}, TLS: routes.TLSOff}
}

// openDatabase is the schild.db of dataDir.
func openDatabase(t *testing.T, dataDir string) *store.Store {
	t.Helper()
	database, err := store.Open(storage.DatabasePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

// view is routes with records at the clocks given (0: no record) from the
// origins given.
func view(all []routes.Route, hlc map[string]uint64, origin map[string]string) (map[string]routes.Route, map[string]routeOrder) {
	items, order := map[string]routes.Route{}, map[string]routeOrder{}
	for _, r := range all {
		items[r.ID] = r
		if hlc[r.ID] != 0 {
			order[r.ID] = routeOrder{hlc: hlc[r.ID], origin: origin[r.ID]}
		}
	}
	return items, order
}

func tableOf(all []routes.Route, hlc map[string]uint64) ([]store.DynamicRoute, error) {
	items, order := view(all, hlc, nil)
	return rowsOf(items, order, nil, nil)
}

func resolved(all []routes.Route, hlc map[string]uint64, origin map[string]string) (load []string, lost []RouteConflict) {
	l, m := resolveRoutes(view(all, hlc, origin))
	for _, r := range l {
		load = append(load, r.ID)
	}
	for _, c := range m {
		lost = append(lost, c)
	}
	sort.Slice(lost, func(i, j int) bool { return lost[i].ID < lost[j].ID })
	return load, lost
}

// Two routes share a host, as two gateways of a group can set them at the same
// moment. A start and a reload read schild.db without the records of the
// group and leave out the same route as the running gateway: the later one.
func TestStoredRoutesKeepTheOrderOfTheRecords(t *testing.T) {
	early, late, none := testRoute("z-early", "http://127.0.0.1:1"), testRoute("a-late", "http://127.0.0.1:1"), testRoute("a-none", "http://127.0.0.1:1")
	early.Hosts, late.Hosts, none.Hosts = []string{"same.example"}, []string{"same.example"}, []string{"same.example"}
	all, clocks := []routes.Route{late, none, early}, map[string]uint64{"z-early": 1, "a-late": 2}
	rows, err := tableOf(all, clocks)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := openDatabase(t, dir).ReplaceDynamicRoutes(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
	got, err := CaddyfileOfStoredRoutes(dir)
	if want := routes.RenderCaddyfile([]routes.Route{early}); err != nil || got != want {
		t.Fatalf("%v, got\n%s\nwant\n%s", err, got, want)
	}
	if load, _ := resolved(all, clocks, nil); len(load) != 1 || load[0] != "z-early" {
		t.Fatalf("the running gateway loads %v", load)
	}
}

// Before the first start there is no schild.db. Asking for the routes does not make one.
func TestStoredRoutesBeforeTheFirstStart(t *testing.T) {
	dir := t.TempDir()
	if text, err := CaddyfileOfStoredRoutes(dir); text != "" || err != nil {
		t.Fatalf("got %q, %v", text, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) > 0 {
		t.Fatalf("the data directory holds %v, %v", files, err)
	}
}

// The order in which routes are looked at when two have one host: the
// earlier clock, then the smaller origin, then the id; a route without a
// record comes after every route with one. A route that lost holds no host:
// a third route with another host of it is loaded.
func TestRoutesAreResolvedInTheOrderOfTheirRecords(t *testing.T) {
	r := func(id string, hosts ...string) routes.Route {
		return routes.Route{ID: id, Hosts: hosts, Upstreams: []string{"http://127.0.0.1:1"}}
	}
	for _, tc := range []struct {
		name   string
		all    []routes.Route
		hlc    map[string]uint64
		origin map[string]string
		load   string
		lost   string
	}{
		{"the earlier clock", []routes.Route{r("a", "h"), r("b", "h")}, map[string]uint64{"a": 9, "b": 5}, nil, "b", "a lost h to b"},
		{"the smaller origin at one clock", []routes.Route{r("a", "h"), r("b", "h")}, map[string]uint64{"a": 5, "b": 5}, map[string]string{"a": "n2", "b": "n1"}, "b", "a lost h to b"},
		{"the id at one clock and origin", []routes.Route{r("b", "h"), r("a", "h")}, map[string]uint64{"a": 5, "b": 5}, nil, "a", "b lost h to a"},
		{"a route without a record after one with a record", []routes.Route{r("a", "h"), r("b", "h")}, map[string]uint64{"b": 99}, nil, "b", "a lost h to b"},
		{"two routes without a record, by id", []routes.Route{r("b", "h"), r("a", "h")}, nil, nil, "a", "b lost h to a"},
		{"a route that lost holds no host", []routes.Route{r("x", "h1"), r("y", "h1", "h2"), r("z", "h2")}, map[string]uint64{"x": 1, "y": 2, "z": 3}, nil, "x z", "y lost h1 to x"},
		{"no host shared", []routes.Route{r("a", "h1"), r("b", "h2")}, map[string]uint64{"a": 2, "b": 1}, nil, "b a", ""},
	} {
		load, lost := resolved(tc.all, tc.hlc, tc.origin)
		var l []string
		for _, c := range lost {
			l = append(l, c.ID+" lost "+c.Host+" to "+c.HeldBy)
		}
		if got := strings.Join(load, " "); got != tc.load || strings.Join(l, "; ") != tc.lost {
			t.Errorf("%s: loaded [%s], not loaded [%s]; want [%s] and [%s]", tc.name, got, strings.Join(l, "; "), tc.load, tc.lost)
		}
	}
}

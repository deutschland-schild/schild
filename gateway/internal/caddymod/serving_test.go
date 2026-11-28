package caddymod

import (
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/contract/websites"
)

func TestHostsOverlap(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"intern.example", "intern.example", true},
		{"Intern.Example", "intern.example", true},
		{"intern.example", "shop.example", false},
		{"*.example", "intern.example", true},
		{"*.intern.example", "a.intern.example", true},
		{"*.intern.example", "a.b.intern.example", false},
		{"*.intern.example", "x.*.example", true},
		{"*.*.example", "a.intern.example", true},
		{"*.example", "*.example.org", false},
		{"intern.example", "a.intern.example", false},
	} {
		if got := hostsOverlap(c.a, c.b); got != c.want {
			t.Errorf("hostsOverlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestRouteOverlaps(t *testing.T) {
	patterns := []string{"intern.example"}
	for route, want := range map[string]bool{
		`{"match":[{"host":["intern.example"]}]}`:               true,
		`{"match":[{"host":["shop.example"]}]}`:                 false,
		`{"match":[{"host":["shop.example","*.example"]}]}`:     true,
		`{"match":[{"host":["shop.example"]},{"path":["/x"]}]}`: true, // a set without a host
		`{"match":[{"host":["a_b.example"]}]}`:                  true, // a host the check cannot read
		`{"match":[{"host":["{http.request.host}"]}]}`:          true,
		`{"handle":[]}`: true, // no matcher
		`{"match":[{"host":["shop.example"],"path":["/x"]}]}`:          false,
		`{"match":[{"host":["shop.example"]},{"host":["x.example"]}]}`: false,
	} {
		if got := routeOverlaps([]byte(route), patterns); got != want {
			t.Errorf("%s: %v, want %v", route, got, want)
		}
	}
}

// Route groups are renumbered, a field "group" of a handler is not.
func TestCanonicalRoute(t *testing.T) {
	canon := func(s string) string {
		t.Helper()
		out, err := canonicalRoute([]byte(s), map[string]string{})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a := canon(`{"group":"group3","handle":[{"handler":"subroute","routes":[{"group":"group7","handle":[{"handler":"vars","group":"closed"}]}]}]}`)
	b := canon(`{"handle":[{"routes":[{"handle":[{"group":"closed","handler":"vars"}],"group":"group9"}],"handler":"subroute"}],"group":"group5"}`)
	if a != b {
		t.Fatalf("the same route with other group numbers:\n%s\n%s", a, b)
	}
	if c := canon(`{"group":"group3","handle":[{"handler":"subroute","routes":[{"group":"group7","handle":[{"handler":"vars","group":"open"}]}]}]}`); c == a {
		t.Fatal("another value of the variable group gives the same route")
	}
	if c := canon(`{"group":"group3","handle":[{"handler":"subroute","routes":[{"group":"group3","handle":[{"handler":"vars","group":"closed"}]}]}]}`); c == a {
		t.Fatal("two routes in one group and in two groups give the same route")
	}
}

func TestRoutesServing(t *testing.T) {
	cfg := func(routes, extra string) []byte {
		return []byte(`{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[` + routes + `]` + extra + `},"srv1":{"listen":[":80"],"routes":[{"match":[{"host":["other.example"]}]}]}}}}}`)
	}
	own := `{"match":[{"host":["intern.example"]}],"handle":[{"handler":"schild"}]}`
	shop := `{"match":[{"host":["shop.example"]}]}`
	serving := func(c []byte) []string {
		t.Helper()
		out, err := RoutesServing(c, []string{"intern.example"}, false)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := serving(cfg(own, ""))
	if len(base) != 1 {
		t.Fatalf("%q", base)
	}
	for name, c := range map[string][]byte{
		"another website before": cfg(shop+","+own, ""),
		"another website after":  cfg(own+","+shop, ""),
	} {
		if got := serving(c); !slices.Equal(got, base) {
			t.Errorf("%s changes the list: %q", name, got)
		}
	}
	for name, c := range map[string][]byte{
		"a wildcard block":       cfg(`{"match":[{"host":["*.example"]}]},`+own, ""),
		"a route without a host": cfg(own+`,{"handle":[]}`, ""),
		"a changed handler":      cfg(`{"match":[{"host":["intern.example"]}],"handle":[{"handler":"static_response"}]}`, ""),
		"a named route":          cfg(own, `,"named_routes":{"x":{"handle":[]}}`),
		"an error route":         cfg(own, `,"errors":{"routes":[{"match":[{"host":["intern.example"]}]}]}`),
		"trusted proxies":        cfg(own, `,"trusted_proxies":{"source":"static"}`),
		"gone":                   cfg(shop, ""),
	} {
		if got := serving(c); slices.Equal(got, base) {
			t.Errorf("%s leaves the list as it was", name)
		}
	}
	// The same host on another server is another entry.
	moved := []byte(`{"apps":{"http":{"servers":{"srv0":{"listen":[":80"],"routes":[` + own + `]}}}}}`)
	if got := serving(moved); slices.Equal(got, base) {
		t.Error("a host on another port leaves the list as it was")
	}
}

func TestBlocksServing(t *testing.T) {
	blocks := []websites.Block{
		{Addresses: []string{"shop.example"}, Schild: true},
		{Addresses: []string{"*.intern.example"}, Schild: true},
		{Addresses: []string{":8080", "c.example:8080"}, Schild: true},
		{Addresses: []string{"x.*.example"}, Schild: true},
	}
	got := BlocksServing(blocks, []string{"*.intern.example"}, false)
	if len(got) != 3 {
		t.Fatalf("%q", got)
	}
	swapped := []websites.Block{blocks[0], blocks[3], blocks[2], blocks[1]}
	if slices.Equal(BlocksServing(swapped, []string{"*.intern.example"}, false), got) {
		t.Fatal("the order of the blocks does not count")
	}
	if all := BlocksServing(blocks, nil, true); len(all) != 4 {
		t.Fatalf("every block counts for the block without a host: %q", all)
	}
}

package served_routes

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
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

// A locked website may get another label, and nothing else of its schild handler.
func TestCanonicalRouteLeavesOutTheLabel(t *testing.T) {
	canon := func(s string) string {
		t.Helper()
		out, err := canonicalRoute([]byte(s), map[string]string{})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a := canon(`{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"schild","website":"shop","label":"shop.example"}]}]}]}`)
	if b := canon(`{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"schild","website":"shop"}]}]}]}`); a != b {
		t.Fatalf("another label gives another route:\n%s\n%s", a, b)
	}
	if b := canon(`{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"schild","website":"laden"}]}]}]}`); a == b {
		t.Fatal("another website gives the same route")
	}
	if canon(`{"handle":[{"handler":"x","label":"a"}]}`) == canon(`{"handle":[{"handler":"x","label":"b"}]}`) {
		t.Fatal("the label of another handler is left out")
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
		out, err := routesServing(c, []string{"intern.example"}, false)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := serving(cfg(own, ""))
	// Its route, the TLS policy of a server that names none, and that
	// the server speaks TLS.
	if len(base) != 3 {
		t.Fatalf("%q", base)
	}
	for name, c := range map[string][]byte{
		"another website before":                           cfg(shop+","+own, ""),
		"another website after":                            cfg(own+","+shop, ""),
		"a named route that no route of its names invokes": cfg(own+`,{"match":[{"host":["shop.example"]}],"handle":[{"handler":"invoke","name":"x"}]}`, `,"named_routes":{"x":{"handle":[]}}`),
	} {
		if got := serving(c); !slices.Equal(got, base) {
			t.Errorf("%s changes the list: %q", name, got)
		}
	}
	for name, c := range map[string][]byte{
		"a wildcard block":       cfg(`{"match":[{"host":["*.example"]}]},`+own, ""),
		"a route without a host": cfg(own+`,{"handle":[]}`, ""),
		"a changed handler":      cfg(`{"match":[{"host":["intern.example"]}],"handle":[{"handler":"static_response"}]}`, ""),
		"an error route":         cfg(own, `,"errors":{"routes":[{"match":[{"host":["intern.example"]}]}]}`),
		"trusted proxies":        cfg(own, `,"trusted_proxies":{"source":"static"}`),
		"gone":                   cfg(shop, ""),
	} {
		if got := serving(c); slices.Equal(got, base) {
			t.Errorf("%s leaves the list as it was", name)
		}
	}
	// A named route counts when a route of its names invokes it, also
	// through another named route.
	invokes := `{"match":[{"host":["intern.example"]}],"handle":[{"handler":"invoke","name":"x"}]}`
	named := func(y string) []byte {
		return cfg(invokes, `,"named_routes":{"x":{"handle":[{"handler":"invoke","name":"y"}]},"y":{"handle":[`+y+`]},"z":{"handle":[]}}`)
	}
	if a, b := serving(named(`{"handler":"schild"}`)), serving(named(`{"handler":"static_response"}`)); slices.Equal(a, b) || len(a) != 5 {
		t.Errorf("a named route behind a named route: %q", a)
	}
	if a := serving(cfg(`{"match":[{"host":["intern.example"]}],"handle":[{"handler":"invoke","name":"{http.vars.route}"}]}`, `,"named_routes":{"x":{"handle":[]},"z":{"handle":[]}}`)); len(a) != 5 {
		t.Errorf("an invoke with a placeholder counts every named route: %q", a)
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
	got := blocksServing(blocks, []string{"*.intern.example"}, false)
	if len(got) != 3 {
		t.Fatalf("%q", got)
	}
	swapped := []websites.Block{blocks[0], blocks[3], blocks[2], blocks[1]}
	if slices.Equal(blocksServing(swapped, []string{"*.intern.example"}, false), got) {
		t.Fatal("the order of the blocks does not count")
	}
	if all := blocksServing(blocks, nil, true); len(all) != 4 {
		t.Fatalf("every block counts for the block without a host: %q", all)
	}
}

func TestWebsitesServing(t *testing.T) {
	ws := []websites.Website{
		{ID: "c.example", Hosts: []string{"c.example", "*.intern.example"}},
		{ID: "x._.example", Hosts: []string{"x.*.example"}},
		{ID: "shop.example", Hosts: []string{"shop.example"}},
	}
	got := websitesServing(ws, []string{"x.*.example"}, false)
	want := []string{"c.example\x00c.example *.intern.example", "x._.example\x00x.*.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	if n := len(websitesServing(ws, []string{"x.*.example"}, true)); n != 3 {
		t.Fatalf("every name: %d websites", n)
	}
}

// The TLS settings of a name count, those of other names do not.
func TestRoutesServingTLS(t *testing.T) {
	cfg := func(policies, strict, subjects string) []byte {
		return []byte(`{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],` + strict + `"routes":[{"match":[{"host":["intern.example"]}]},{"match":[{"host":["shop.example"]}]}],"tls_connection_policies":[` + policies + `]}}},"tls":{"automation":{"policies":[{"subjects":[` + subjects + `],"issuers":[{"module":"internal"}]}]},"certificates":{"load_files":[{"certificate":"` + strconv.Itoa(len(subjects)) + `.pem"}]}}}}`)
	}
	mtls := `{"match":{"sni":["intern.example"]},"client_authentication":{"mode":"require_and_verify"}},{}`
	base := cfg(mtls, "", `"intern.example"`)
	same := func(name string, other []byte, want bool) {
		t.Helper()
		a, err := routesServing(base, []string{"intern.example"}, false)
		if err != nil {
			t.Fatal(err)
		}
		b, err := routesServing(other, []string{"intern.example"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Equal(a, b) != want {
			t.Errorf("%s: same = %v", name, !want)
		}
	}
	same("a policy and a subject of another name, another certificate", cfg(`{"match":{"sni":["shop.example"]},"client_authentication":{"mode":"request"}},`+mtls, "", `"intern.example","shop.example"`), true)
	same("another name in its policy", cfg(`{"match":{"sni":["intern.example","shop.example"]},"client_authentication":{"mode":"require_and_verify"}},{}`, "", `"intern.example"`), true)
	same("its client certificate is gone", cfg(`{}`, "", `"intern.example"`), false)
	same("a policy for every name in front", cfg(`{},`+mtls, "", `"intern.example"`), false)
	same("a wildcard policy in front", cfg(`{"match":{"sni":["*.example"]}},`+mtls, "", `"intern.example"`), false)
	same("strict_sni_host", cfg(mtls, `"strict_sni_host":false,`, `"intern.example"`), false)
	same("a key of a later Caddy", cfg(mtls, `"something_new":true,`, `"intern.example"`), false)
	same("its issuer is for every name", cfg(mtls, "", ``+`"*.example"`), false)
}

// What Caddy decides from the whole config and from all websites of a
// server.
func TestRoutesServingAround(t *testing.T) {
	own := `{"match":[{"host":["intern.example"]}],"handle":[{"handler":"schild"}]}`
	cfg := func(top, httpKeys, server, routes, tlsApp string) []byte {
		return []byte(`{` + top + `"apps":{"http":{` + httpKeys + `"servers":{"srv0":{"listen":[":443"],` + server + `"routes":[` + own + routes + `]}}}` + tlsApp + `}}`)
	}
	base := cfg("", "", "", "", "")
	same := func(name string, other []byte, want bool) {
		t.Helper()
		a, err := routesServing(base, []string{"intern.example"}, false)
		if err != nil {
			t.Fatal(err)
		}
		b, err := routesServing(other, []string{"intern.example"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Equal(a, b) != want {
			t.Errorf("%s: same = %v", name, !want)
		}
	}
	shop := `,{"match":[{"host":["shop.example"]}]}`
	same("the HTTP port", cfg("", `"http_port":443,`, "", "", ""), false)
	same("the pki app", cfg("", "", "", "", `,"pki":{"certificate_authorities":{"local":{}}}`), false)
	same("the logging", cfg(`"logging":{"logs":{"default":{"level":"DEBUG"}}},`, "", "", "", ""), true)
	same("a key of the config a later Caddy adds", cfg(`"something":{},`, "", "", "", ""), false)
	same("the logs of the server", cfg("", "", `"logs":{"logger_names":{"shop.example":["x"]}},`, shop, ""), true)
	// The websites without TLS settings get a policy with their names
	// when another website has an issuer of its own.
	same("the first website with an issuer of its own", cfg("", "", "", shop, `,"tls":{"automation":{"policies":[{"subjects":["intern.example"]},{"subjects":["shop.example"],"issuers":[{"module":"internal"}]}]}}`), true)
	same("a policy for every name behind its own", cfg("", "", "", shop, `,"tls":{"automation":{"policies":[{"subjects":["intern.example"]},{"issuers":[{"module":"internal"}]}]}}`), false)
	// A skipped host does not turn TLS on, and the server of the base
	// speaks TLS for intern.example.
	same("its host is skipped, so the server speaks no TLS", cfg("", "", `"automatic_https":{"skip":["intern.example"]},`, "", ""), false)
	same("the host of another website is skipped", cfg("", "", `"automatic_https":{"skip":["shop.example"]},`, shop, ""), true)

	// An address or a name with "_" is a host as any other.
	odd := `,{"match":[{"host":["::1"]}]},{"match":[{"host":["a_b.example"]}]}`
	base = cfg("", "", "", odd, "")
	same("a new website next to an IPv6 address", cfg("", "", "", odd+shop, ""), true)
	base = cfg("", "", "", "", `,"tls":{"certificates":{"load_folders":["/d1"],"automate":["intern.example"]}}`)
	same("another folder of certificates", cfg("", "", "", "", `,"tls":{"certificates":{"load_folders":["/d2"],"automate":["intern.example"]}}`), false)
	same("another name to automate, another file", cfg("", "", "", shop, `,"tls":{"certificates":{"load_folders":["/d1"],"automate":["intern.example","shop.example"],"load_files":[{"certificate":"s.pem","key":"s.key","tags":["cert0"]}]}}`), true)
	base = cfg("", "", "", "", `,"tls":{"automation":{"policies":[{"issuers":[{"module":"internal"}]}]}}`)
	same("a policy without a name at the end is one for every name", cfg("", "", "", "", `,"tls":{"automation":{"policies":[{"issuers":[{"module":"internal"}]},{"subjects":[]}]}}`), false)
	base = cfg("", "", "", "", "")

	// The tags of the certificates are numbered through the Caddyfile.
	tagged := func(tag, files string) []byte {
		return cfg("", "", `"tls_connection_policies":[{"match":{"sni":["intern.example"]},"certificate_selection":{"any_tag":["`+tag+`"]}},{}],`, "", `,"tls":{"certificates":{"load_files":[`+files+`]}}`)
	}
	file := func(name, tag string) string {
		return `{"certificate":"` + name + `.pem","key":"` + name + `.key","tags":["` + tag + `"]}`
	}
	base = tagged("cert0", file("intern", "cert0"))
	same("another certificate before its own", tagged("cert1", file("aaa", "cert0")+","+file("intern", "cert1")), true)
	same("another file under its tag", tagged("cert0", file("aaa", "cert0")), false)
}

// A server with nothing but the routes schild puts in front has no
// settings that count.
func TestRoutesServingOwnRoutes(t *testing.T) {
	front, _ := json.Marshal([]any{hot_path.HideServerHeadersRoute(), hot_path.RequestSeenRoute()})
	routes := strings.TrimSuffix(strings.TrimPrefix(string(front), "["), "]")
	cfg := func(server, more string) []byte {
		return []byte(`{"apps":{"http":{"servers":{"srv0":{"listen":[":80"],` + server + `"routes":[` + routes + more + `]}}}}}`)
	}
	serving := func(c []byte) []string {
		t.Helper()
		out, err := routesServing(c, []string{"intern.example"}, false)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := serving(cfg("", ""))
	if len(base) != 2 {
		t.Fatalf("%q", base)
	}
	if got := serving(cfg(`"trusted_proxies":{"source":"static"},`, `,{"match":[{"host":["plain.example"]}]}`)); !slices.Equal(got, base) {
		t.Errorf("the first block of another name on the server of the redirects: %q", got)
	}
	if got := serving(cfg(`"trusted_proxies":{"source":"static"},`, `,{"handle":[{"handler":"static_response"}]}`)); len(got) != 6 {
		t.Errorf("with a route of the Caddyfile for every name the settings count: %q", got)
	}
}

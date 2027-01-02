package caddy_config

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

// TestSiteBlocksRealWorld runs the Caddyfiles of the FEAT-11/FEAT-04 measurement
// (results/FEAT-11-FEAT-04-messung/d36/derive/cases, the real-world set r01-r18;
// r15 is refused by Caddy itself): the blocks the gateway derives must be
// the blocks of the measurement's independent reading, and the websites
// must be the same.
func TestSiteBlocksRealWorld(t *testing.T) {
	dirs, err := filepath.Glob("testdata/websites/*")
	if err != nil || len(dirs) < 20 {
		t.Fatalf("cases: %v %d", err, len(dirs))
	}
	for _, d := range dirs {
		t.Run(filepath.Base(d), func(t *testing.T) {
			var c struct {
				Resolve []string         `json:"resolve"`
				Blocks  []websites.Block `json:"blocks"`
			}
			raw, err := os.ReadFile(filepath.Join(d, "case.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			p, _ := filepath.Abs(filepath.Join(d, "Caddyfile"))
			ing, err := checkedIngress(p, t.TempDir())
			if ing == nil {
				t.Fatal(err)
			}
			got, err := SiteBlocks(p, ing.Check)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.Blocks) {
				t.Fatalf("blocks\n got %+v\nwant %+v", got, c.Blocks)
			}
			gs, gerr := websites.Derive(websites.Input{Mode: websites.ModeIngress, Blocks: got})
			ws, werr := websites.Derive(websites.Input{Mode: websites.ModeIngress, Blocks: c.Blocks})
			if (gerr == nil) != (werr == nil) {
				t.Fatalf("derive: %v vs %v", gerr, werr)
			}
			if werr != nil {
				return
			}
			if !reflect.DeepEqual(gs.Websites, ws.Websites) {
				t.Fatalf("websites %+v, want %+v", gs.Websites, ws.Websites)
			}
			for _, h := range c.Resolve {
				if gs.Resolve(h) != ws.Resolve(h) {
					t.Fatalf("resolve %s: %q, want %q", h, gs.Resolve(h), ws.Resolve(h))
				}
			}
		})
	}
}

// TestSiteBlocksRedirectAndApp: the usual setups give one website each, and
// every host a block with schild serves resolves to a website, so the sum
// over websites is the gateway total.
func TestSiteBlocksRedirectAndApp(t *testing.T) {
	cases := []struct {
		name, caddyfile string
		want            []string // id/protection
	}{
		{"http redirect plus https app", `
http://shop.example.org {
	redir https://shop.example.org{uri} 308
}
shop.example.org {
	schild
	reverse_proxy 127.0.0.1:9
}`, []string{"shop.example.org/protected"}},
		{"www redirect", `
www.example.org {
	redir https://example.org{uri}
}
example.org {
	schild
	reverse_proxy 127.0.0.1:9
}`, []string{"example.org/protected"}},
		{"several apps on one server with redirects", `
http://a.example.org, http://b.example.org {
	redir https://{host}{uri}
}
a.example.org {
	schild
	reverse_proxy 127.0.0.1:9
}
b.example.org {
	schild
	reverse_proxy 127.0.0.1:10
}
c.example.org {
	schild
	php_fastcgi 127.0.0.1:9000
}`, []string{"a.example.org/protected", "b.example.org/protected", "c.example.org/protected"}},
		{"mixed protection is partial", `
mixed.example.org {
	schild
	reverse_proxy 127.0.0.1:9
}
http://mixed.example.org {
	schild off
	reverse_proxy 127.0.0.1:9
}`, []string{"mixed.example.org/partial"}},
		{"ipv6 in any textual form", `
[2001:DB8:0:0::1]:8443 {
	schild
	reverse_proxy 127.0.0.1:9
}
http://[2001:db8::1] {
	redir https://[2001:db8::1]:8443{uri}
}`, []string{"ipv6-2001-db8--1/protected"}},
		// FEAT-04 fix round 2 (re-measurement B 3.1, n06c/n15): schild in every
		// handle branch instead of at the top; the validator accepts it.
		{"schild in every handle branch", `
full.example.org {
	redir /old /new
	handle_path /api/* {
		schild
		reverse_proxy 127.0.0.1:9
	}
	handle {
		schild
		reverse_proxy 127.0.0.1:9
	}
	handle_errors {
		respond 500
	}
}
blog.example.org {
	schild
	reverse_proxy 127.0.0.1:9
}`, []string{"full.example.org/protected", "blog.example.org/protected"}},
		{"named route with a matcher reaches its backend", `
&(app) {
	schild
	@api path /api/*
	reverse_proxy @api 127.0.0.1:9
}
a.example.org {
	invoke app
}`, []string{"a.example.org/protected"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", "{\n\tadmin off\n}\n"+tc.caddyfile+"\n")
			ing, err := checkedIngress(p, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			blocks, err := SiteBlocks(p, ing.Check)
			if err != nil {
				t.Fatal(err)
			}
			set, err := websites.Derive(websites.Input{Mode: websites.ModeIngress, Blocks: blocks})
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, w := range set.Websites {
				ids = append(ids, w.ID+"/"+w.Protection)
			}
			if !reflect.DeepEqual(ids, tc.want) {
				t.Fatalf("websites %v, want %v (blocks %+v)", ids, tc.want, blocks)
			}
			for _, b := range blocks {
				if !b.Schild {
					continue
				}
				for _, a := range b.Addresses {
					if set.Resolve(hostPort(a)) == "" {
						t.Fatalf("%s resolves to no website", a)
					}
				}
			}
		})
	}
}

// hostPort is the host[:port] of a site address (scheme and path cut).
func hostPort(a string) string {
	if _, rest, ok := strings.Cut(a, "://"); ok {
		a = rest
	}
	a, _, _ = strings.Cut(a, "/")
	return a
}

func TestSiteBlocksDeriveWebsites(t *testing.T) {
	dir := t.TempDir()
	p := embedded_caddy.WriteFile(t, dir, "Caddyfile", `{
	admin off
}
(protect) {
	schild
}
shop.example.org, www.shop.example.org {
	import protect
	reverse_proxy 127.0.0.1:9
}
http://shop.example.org:8443 {
	import protect
	reverse_proxy 127.0.0.1:9
}
verein.example {
	schild
	reverse_proxy 127.0.0.1:10
}
legacy.example.org {
	schild off
	reverse_proxy 127.0.0.1:11
}
www.verein.example {
	redir https://verein.example{uri}
}
`)
	ing, err := checkedIngress(p, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := SiteBlocks(p, ing.Check)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 5 || !blocks[0].Schild || !blocks[1].Schild || blocks[3].Schild || !blocks[3].Proxies || !blocks[3].Off || blocks[4].Schild || blocks[4].Proxies {
		t.Fatalf("blocks: %+v", blocks)
	}
	set, err := websites.Derive(websites.Input{Mode: websites.ModeIngress, Blocks: blocks})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, w := range set.Websites {
		ids = append(ids, w.ID+"/"+w.Protection)
	}
	want := []string{"shop.example.org/protected", "verein.example/protected", "legacy.example.org/unprotected"}
	if len(ids) != len(want) {
		t.Fatalf("websites %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("websites %v, want %v", ids, want)
		}
	}
	if got := set.Resolve("www.shop.example.org:443"); got != "shop.example.org" {
		t.Fatalf("resolve: %q", got)
	}
}

// FuzzResolveFollowsCaddy: a Host that Caddy's host matcher routes to the
// site address of a website resolves to that website (FEAT-04). The seeds are
// the spellings of the security audit of 2026-11-05.
func FuzzResolveFollowsCaddy(f *testing.F) {
	addrs := []string{"secret.example.org", "*.kunden.example.org", "[2001:db8::1]", "192.0.2.10"}
	var in websites.Input
	in.Mode = websites.ModeIngress
	var matchers []caddyhttp.MatchHost
	for _, a := range addrs {
		in.Blocks = append(in.Blocks, websites.Block{Addresses: []string{a}, Schild: true, Proxies: true})
		m := caddyhttp.MatchHost{strings.Trim(a, "[]")} // the adapter writes IPv6 hosts without brackets
		if err := m.Provision(caddy.Context{}); err != nil {
			f.Fatal(err)
		}
		matchers = append(matchers, m)
	}
	set, err := websites.Derive(in)
	if err != nil {
		f.Fatal(err)
	}
	for _, h := range []string{"secret.example.org", "secret.example.org:abc", "secret.example.org:", "secret.example.org:0443", "secret.example.org:70000",
		"[secret.example.org]", "[secret.example.org]:443", "SECRET.example.org", "ſecret.example.org", "a_b.kunden.example.org", "*.kunden.example.org",
		".kunden.example.org", "-a.kunden.example.org:1", "a.Kunden.example.org", "2001:DB8::1", "[2001:db8::1]:x", "192.0.2.10:", "[192.0.2.10]"} {
		f.Add(h)
	}
	f.Fuzz(func(t *testing.T, host string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		for i, m := range matchers {
			if m.Match(r) {
				if got, want := set.Resolve(host), set.Websites[i].ID; got != want {
					t.Fatalf("Host %q: Caddy routes it to %s, Resolve gives %q", host, addrs[i], got)
				}
			}
		}
	})
}

// TestBindWebsites: every schild handler of a site block carries the website
// of that block, also under handle_errors; a host-less block and a named
// route keep reading the Host (FEAT-04).
func TestBindWebsites(t *testing.T) {
	dir := t.TempDir()
	cf := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(cf, []byte(`{
	auto_https off
}

&(shared) {
	schild
	reverse_proxy 127.0.0.1:9
}

http://secret.example.org, http://www.secret.example.org {
	schild
	reverse_proxy 127.0.0.1:9
	handle_errors {
		schild
		respond "error"
	}
}

http://*.kunden.example.org {
	route {
		schild
		reverse_proxy 127.0.0.1:9
	}
}

http://shared.example.org {
	invoke shared
}

:8080 {
	schild
	reverse_proxy 127.0.0.1:9
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _, err := ReadCaddyfile(cf)
	if err != nil {
		t.Fatal(err)
	}
	found, err := site_routes.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := SiteBlocks(cf, CaddyfileCheck{Sites: found})
	if err != nil {
		t.Fatal(err)
	}
	set, err := websites.Derive(websites.Input{Mode: websites.ModeIngress, Blocks: blocks})
	if err != nil {
		t.Fatal(err)
	}
	out, err := BindWebsites(raw, set)
	if err != nil {
		t.Fatal(err)
	}
	// website of every schild handler, keyed by the hosts of its top-level route
	got := map[string][]string{}
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch x := v.(type) {
		case map[string]any:
			if x["handler"] == "schild" {
				w, _ := x["website"].(string)
				got[key] = append(got[key], w)
			}
			for _, c := range x {
				walk(c, key)
			}
		case []any:
			for _, c := range x {
				walk(c, key)
			}
		}
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	for _, s := range m["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any) {
		srv := s.(map[string]any)
		lists := []any{srv["routes"]}
		if e, ok := srv["errors"].(map[string]any); ok {
			lists = append(lists, e["routes"])
		}
		for _, l := range lists {
			for _, rt := range l.([]any) {
				route := rt.(map[string]any)
				key := "(none)"
				if b, err := json.Marshal(route["match"]); err == nil && route["match"] != nil {
					key = string(b)
				}
				walk(route["handle"], key)
			}
		}
		walk(srv["named_routes"], "(named)")
	}
	want := map[string][]string{
		`[{"host":["secret.example.org","www.secret.example.org"]}]`: {"secret.example.org", "secret.example.org"}, // site and handle_errors
		`[{"host":["*.kunden.example.org"]}]`:                        {"_.kunden.example.org"},
		"(none)":                                                     {""},
		"(named)":                                                    {""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("schild handlers:\n got %v\nwant %v", got, want)
	}
}

// TestFrontCaddyfileAdapts: the Caddy front template of deploy/ is a valid
// Caddyfile for the pinned Caddy, and its 502 handler refuses to fail open
// while the lock file is missing (FEAT-09, FEAT-01).
func TestFrontCaddyfileAdapts(t *testing.T) {
	raw, _, err := ReadCaddyfile("../../../deploy/Caddyfile.front")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"not":[{"file":{"root":"/var/lib/schild/access","try_files":["active.json"]}}]`) {
		t.Fatalf("no unknown-lock matcher in the adapted config:\n%s", raw)
	}
}

// TestNameOfAWebsite is AC-10 of RFC-0174: a website has the name of the first host of its
// site block, or the one of `schild { name ... }`, and every handler of the block has it.
func TestNameOfAWebsite(t *testing.T) {
	const proxy = "\treverse_proxy 127.0.0.1:9\n"
	const named = "\tschild {\n\t\tname intranet\n\t}\n"
	const app = "&(app) {\n\tschild\n" + proxy + "}\n"
	const other = "http://other.example.com {\n" + named + proxy + "}\n"
	for _, c := range []struct {
		name, caddyfile string
		want            []string // id: hosts
		handlers        []string // the website of each handler, sorted, each once
		refused         string
	}{
		{name: "the first host", caddyfile: "http://shop.example.org, http://www.shop.example.org {\n\tschild\n" + proxy + "}\n",
			want: []string{"shop.example.org: shop.example.org www.shop.example.org"}, handlers: []string{"shop.example.org"}},
		{name: "a name", caddyfile: "http://intern.example.org {\n" + named + proxy + "}\n",
			want: []string{"intranet: intern.example.org"}, handlers: []string{"intranet"}},
		{name: "a name, another host", caddyfile: "http://neu.example.org, https://neu.example.org:8443 {\n" + named + proxy + "}\n",
			want: []string{"intranet: neu.example.org"}, handlers: []string{"intranet"}},
		{name: "one name in two blocks", caddyfile: "http://a.example.org {\n" + named + proxy + "}\nhttp://b.example.org {\n" + named + proxy + "}\n",
			want: []string{"intranet: a.example.org b.example.org"}, handlers: []string{"intranet"}},
		{name: "one host in two websites", caddyfile: "http://a.example.org {\n\tschild\n" + proxy + "}\nhttp://a.example.org:8080 {\n" + named + proxy + "}\n",
			want: []string{"a.example.org: a.example.org", "intranet: a.example.org"}, handlers: []string{"a.example.org", "intranet"}},
		{name: "handle_errors", caddyfile: "http://a.example.org {\n" + named + proxy + "\thandle_errors {\n\t" + named + proxy + "\t}\n}\n",
			want: []string{"intranet: a.example.org"}, handlers: []string{"intranet"}},
		{name: "no host", caddyfile: ":8080 {\n" + named + proxy + "}\n",
			want: []string{"intranet: "}, handlers: []string{"intranet"}},
		{name: "a named route in two websites with one host", caddyfile: app + "http://a.example.org:8080 {\n" + named + proxy + "}\nhttp://a.example.org {\n\tinvoke app\n}\n",
			want: []string{"intranet: a.example.org", "a.example.org: a.example.org"}, handlers: []string{"a.example.org", "intranet"}},
		{name: "a named route under a wildcard", caddyfile: app + "http://*.example.org {\n\tinvoke app\n}\n" + other,
			want: []string{"_.example.org: *.example.org", "intranet: other.example.com"}, handlers: []string{"_.example.org", "intranet"}},
		{name: "a named route in a block with a name and no host", caddyfile: app + ":8080 {\n\thandle /x/* {\n" + named + proxy + "\t}\n\thandle {\n\t\tinvoke app\n\t}\n}\n",
			want: []string{"intranet: "}, handlers: []string{"intranet"}},
		{name: "a named route in a block whose name stands in handle_errors", caddyfile: app + "http://a.example.org {\n\tinvoke app\n\thandle_errors {\n" + named + proxy + "\t}\n}\n",
			want: []string{"intranet: a.example.org"}, handlers: []string{"intranet"}},
		{name: "a named route that invokes another", caddyfile: app + "&(outer) {\n\tinvoke app\n}\nhttp://a.example.org {\n\tinvoke outer\n}\nhttp://b.example.org {\n\tinvoke outer\n}\n" + other,
			want: []string{"a.example.org: a.example.org", "b.example.org: b.example.org", "intranet: other.example.com"}, handlers: []string{"a.example.org", "b.example.org", "intranet"}},
		{name: "a named route in a block without a host too", caddyfile: app + ":80 {\n\tinvoke app\n}\nhttp://a.example.org {\n\tinvoke app\n}\n" + other,
			want: []string{"_any: ", "a.example.org: a.example.org", "intranet: other.example.com"}, handlers: []string{"", "a.example.org", "intranet"}},
		{name: "a host in two websites, and a block without a host with a name", caddyfile: "http://a.example.org {\n\tschild\n" + proxy + "}\nhttp://a.example.org:8080 {\n" + named + proxy + "}\n:9090 {\n\tschild {\n\t\tname rest\n\t}\n" + proxy + "}\n",
			want: []string{"a.example.org: a.example.org", "intranet: a.example.org", "rest: "}, handlers: []string{"a.example.org", "intranet", "rest"}},
		{name: "a host in two websites, and a block without a host and a name", caddyfile: "http://a.example.org {\n\tschild\n" + proxy + "}\nhttp://a.example.org:8080 {\n" + named + proxy + "}\n:9090 {\n\tschild\n" + proxy + "}\n",
			refused: "a.example.org is in the websites a.example.org and intranet, and the site block without a host on :9090"},
		{name: "a wildcard in two websites, and a block without a host that invokes a route", caddyfile: app + "http://*.example.org {\n\tschild\n" + proxy + "}\nhttp://*.example.org:8080 {\n" + named + proxy + "}\n:9090 {\n\tinvoke app\n}\n",
			refused: "*.example.org is in the websites _.example.org and intranet, and the site block without a host on :9090"},
		{name: "a host in two websites, and a block with it that is no website", caddyfile: "http://a.example.org {\n\tschild\n" + proxy + "}\nhttp://a.example.org:8080 {\n" + named + proxy + "}\nhttp://a.example.org:9090, http://a_b.example.org:9090 {\n\tschild\n" + proxy + "}\n",
			refused: "a.example.org is in the websites a.example.org and intranet, and the site block a.example.org, a_b.example.org"},
		{name: "a named route where no website has a name", caddyfile: app + "http://a.example.org {\n\tinvoke app\n}\nhttp://b.example.org {\n\tinvoke app\n}\n",
			want: []string{"a.example.org: a.example.org", "b.example.org: b.example.org"}, handlers: []string{""}},
		{name: "a named route with the name of a copy", caddyfile: app + "\"&(app (website a.example.org))\" {\n\trespond hi\n}\nhttp://a.example.org {\n\tinvoke \"app (website a.example.org)\"\n\tinvoke app\n}\n" + other,
			refused: "rename it"},
		{name: "a name and none in one block", caddyfile: "http://a.example.org {\n" + named + proxy + "\thandle_errors {\n\t\tschild\n\t\trespond 500\n\t}\n}\n",
			refused: "site block http://a.example.org: one `schild` has a name and another has none"},
		{name: "two names in one block", caddyfile: "http://a.example.org {\n\thandle /x/* {\n" + named + proxy + "\t}\n\thandle {\n\t\tschild {\n\t\t\tname other\n\t\t}\n" + proxy + "\t}\n}\n",
			refused: "it has the names intranet and other"},
		{name: "a reserved name", caddyfile: "http://a.example.org {\n\tschild {\n\t\tname default\n\t}\n}\n", refused: "reserved"},
		{name: "no name", caddyfile: "http://a.example.org {\n\tschild {\n\t\tname Intra_Net\n\t}\n}\n", refused: "website name"},
		{name: "a name in a named route", caddyfile: "&(app) {\n" + named + proxy + "}\nhttp://a.example.org {\n\tinvoke app\n}\n", refused: "names the website of a site block"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			n, err := ConfigFor{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile", c.caddyfile), DataDir: dir}.CheckCaddyfile(nil, nil)
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("got %v, want an error with %q", err, c.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, w := range n.Websites.Websites {
				got = append(got, w.ID+": "+strings.Join(w.Hosts, " "))
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("websites %q, want %q", got, c.want)
			}
			found := map[string]bool{}
			for _, m := range regexp.MustCompile(`"handler":"schild"(?:,"website":"([^"]*)")?`).FindAllStringSubmatch(string(n.Ingress.JSON), -1) {
				found[m[1]] = true
			}
			if handlers := slices.Sorted(maps.Keys(found)); !reflect.DeepEqual(handlers, c.handlers) {
				t.Errorf("handlers of %q, want %q", handlers, c.handlers)
			}
		})
	}
}

// A label is shown in place of the name and has no part in the id, and it is no setting of
// the website.
func TestLabelOfAWebsite(t *testing.T) {
	const proxy = "\treverse_proxy 127.0.0.1:9\n"
	block := func(options string) string { return "\tschild {\n" + options + "\t}\n" }
	for _, c := range []struct {
		name, caddyfile, id, label, refused string
	}{
		{name: "with a name", caddyfile: "http://neu.example.org {\n" + block("\t\tname shop\n\t\tlabel neu.example.org\n") + proxy + "}\n", id: "shop", label: "neu.example.org"},
		{name: "without a name", caddyfile: "http://shop.example.org {\n" + block("\t\tlabel \"Der Laden\"\n") + proxy + "}\n", id: "shop.example.org", label: "Der Laden"},
		{name: "in handle_errors too", caddyfile: "http://a.example.org {\n" + block("\t\tname shop\n\t\tlabel Shop\n") + proxy + "\thandle_errors {\n" + block("\t\tname shop\n") + proxy + "\t}\n}\n", id: "shop", label: "Shop"},
		{name: "two labels", caddyfile: "http://a.example.org {\n" + block("\t\tname shop\n\t\tlabel Shop\n") + proxy + "\thandle_errors {\n" + block("\t\tname shop\n\t\tlabel Laden\n") + proxy + "\t}\n}\n", refused: "labels"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", c.caddyfile)
			raw, _, err := ReadCaddyfile(p)
			if err != nil {
				t.Fatal(err)
			}
			blocks, err := SiteBlocks(p, CaddyfileCheck{})
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("error %v, want %q", err, c.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			set, err := websites.Derive(websites.Input{Mode: websites.ModeIngress, Blocks: blocks})
			if err != nil {
				t.Fatal(err)
			}
			if w := set.Websites[0]; len(set.Websites) != 1 || w.ID != c.id || w.Label != c.label {
				t.Fatalf("%+v", set.Websites)
			}
			bound, err := BindWebsites(raw, set)
			if err != nil {
				t.Fatal(err)
			}
			if settings, err := schildBlocksOf(bound); err != nil || len(settings) != 0 {
				t.Fatalf("settings %s, %v", settings, err)
			}
		})
	}
}

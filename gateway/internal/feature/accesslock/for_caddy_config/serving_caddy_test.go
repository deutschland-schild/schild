package for_caddy_config

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

// For every site address A of a locked website (as ParseAddress reads it),
// every request host H that Caddy routes to A, and every host S of another
// route that Caddy also matches against H: routeOverlaps must count S. Caddy
// keeps a dot at the end of a host and matches "a.*.*" against "a.b.", the
// websites drop the dot.
func TestRouteOverlapsAgainstCaddy(t *testing.T) {
	labels := []string{"a", "s", "k", "*", "x", "ſ", "K", "ü", "xn--tda", "A", "a_b", "1", "İ"}
	var hosts []string
	var gen func(prefix []string, n int)
	gen = func(prefix []string, n int) {
		if len(prefix) > 0 {
			h := strings.Join(prefix, ".")
			hosts = append(hosts, h, h+".")
		}
		if n == 0 {
			return
		}
		for _, l := range labels {
			gen(append(append([]string(nil), prefix...), l), n-1)
		}
	}
	gen(nil, 3)
	hosts = append(hosts, "::1", "2001:db8::1", "1.2.3.4", "*.*.*.*", "*.2.3.4")
	reqLabels := []string{"a", "s", "k", "x", "xn--tda", "A", "S", "a_b", "1", "", "*", "xn--hop-1na", "xn--9ca"}
	var reqs []string
	var gen2 func(prefix []string, n int)
	gen2 = func(prefix []string, n int) {
		if len(prefix) > 0 {
			reqs = append(reqs, strings.Join(prefix, "."))
		}
		if n == 0 {
			return
		}
		for _, l := range reqLabels {
			gen2(append(append([]string(nil), prefix...), l), n-1)
		}
	}
	gen2(nil, 3)
	reqs = append(reqs, "::1", "[::1]", "2001:db8::1", "1.2.3.4", "a.s.k.x")

	type prov struct {
		raw string
		m   caddyhttp.MatchHost
		key string // ParseAddress key, "" when it is no readable name
	}
	var ms []prov
	for _, h := range hosts {
		m := caddyhttp.MatchHost{h}
		if err := m.Provision(caddy.Context{}); err != nil {
			continue
		}
		p := prov{raw: h, m: m}
		if a, err := websites.ParseAddress(site_routes.AddressOfHost(h)); err == nil && a.ID() != websites.AnyID {
			p.key = a.Key
		}
		ms = append(ms, p)
		if !strings.Contains(m[0], "*") && !strings.HasSuffix(m[0], ".") {
			reqs = append(reqs, m[0]) // the host as Caddy compares it
		}
	}
	t.Logf("%d matcher hosts, %d request hosts", len(ms), len(reqs))
	bad := map[string]bool{}
	for _, h := range reqs {
		r, _ := http.NewRequest("GET", "http://x/", nil)
		r.Host = h
		r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		var hit []prov
		for _, p := range ms {
			if p.m.Match(r) {
				hit = append(hit, p)
			}
		}
		for _, a := range hit {
			if a.key == "" {
				continue // no website host: the block is dropped from the websites
			}
			for _, s := range hit {
				route, _ := json.Marshal(map[string]any{"match": []any{map[string]any{"host": []string{s.raw}}}})
				if !routeOverlaps(route, []string{a.key}) {
					k := a.raw + " | " + s.raw
					if !bad[k] && len(bad) < 40 {
						t.Errorf("request host %q: locked address %q (key %q) and route host %q (key %q): not counted", h, a.raw, a.key, s.raw, s.key)
					}
					bad[k] = true
				}
			}
		}
	}
}

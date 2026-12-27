package request_path

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/allowlisttest"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/behaviourtest"
	behaviourconfig "github.com/deutschland-schild/schild/gateway/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/feature/blocked_addresses/blocked_addressestest"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// BenchmarkGateBehaviour measures what the behaviour rules add to a request,
// without rules of the WAF: one that passes, a login, and the three ways to be
// stopped before the WAF.
func BenchmarkGateBehaviour(b *testing.B) {
	const ip = "203.0.113.7"
	set := behaviourconfig.BehaviourConfig{Presets: []string{"wordpress"}, PresetLimitsMode: config.BehaviourOff}
	for _, id := range config.ScenarioIDs {
		set.Scenarios.Get(id).Mode = config.BehaviourDetect
	}
	limited := set
	limited.RateLimits = []behaviourconfig.RateLimitConfig{{ID: "rl", Route: "/**", Limit: 1, Window: caddy.Duration(24 * time.Hour), Burst: 1, Mode: config.BehaviourBlock}}
	for _, bm := range []struct {
		name, method, path, body string
		set                      behaviourconfig.BehaviourConfig
		blocked                  bool
		site                     []blocked_addressestest.BlockedAddress
		status                   int
	}{
		{name: "passes", method: "GET", path: "/blog/hello-world/?page=2", set: set, status: 200},
		{name: "login", method: "POST", path: "/wp-login.php", body: "log=admin&pwd=x", set: set, status: 200},
		{name: "blocked", method: "GET", path: "/", set: set, blocked: true, status: 403},
		{name: "website_block", method: "GET", path: "/", set: set, site: []blocked_addressestest.BlockedAddress{{ID: "wb-1", Website: "shop.example", IP: ip}}, status: 403},
		{name: "rate_limited", method: "GET", path: "/", set: limited, status: 429},
	} {
		b.Run(bm.name, func(b *testing.B) {
			res, _ := clientip.New(nil, nil)
			g := New(Settings{Mode: decide.ModeAutoblock, Resolver: res})
			g.RulesOff = func() bool { return true }
			g.SetReady(true)
			g.Attribution.WebsiteOfHost = func(string) string { return "shop.example" }
			eng := behaviourtest.NewEmptyEngine(behaviourtest.EngineConfig{Behaviour: bm.set, InstalledAt: time.Now().Add(-60 * 24 * time.Hour)})
			if bm.blocked {
				eng.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: decisions.Dashboard, Duration: time.Hour, Time: time.Now()}, decisions.IncidentOfRecord("AAAA-BBBB"))
			}
			alsoUse(g, Modules{Allowlist: allowlisttest.NewAllowlistState()})
			useBehaviour(g, eng)
			blockForWebsite(g, bm.site...)
			h := g.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
			do := func() int {
				req := httptest.NewRequest(bm.method, bm.path, strings.NewReader(bm.body))
				req.RemoteAddr = ip + ":4444"
				req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
				req.Header.Set("Accept", "text/html")
				req.Header.Set("Cookie", "a=1; b=2")
				if bm.body != "" {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				return w.Code
			}
			do() // takes the one token of the limit
			if got := do(); got != bm.status {
				b.Fatalf("status %d, want %d", got, bm.status)
			}
			b.ReportAllocs()
			for b.Loop() {
				do()
			}
		})
	}
}

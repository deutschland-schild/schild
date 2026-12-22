package gate

import (
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// Regression tests for contracts/human-check.md §2.3 (verified good bots skip
// browser verification) and monitoring.Challenged counting.
func TestHumanCheckGoodBotBypassAndChallengedCounter(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	e.g.siteID = func(string) string { return "shop.example" }

	eng, err := bots.New(config.Bots{}, func() time.Time { return crawlerClock })
	if err != nil {
		t.Fatal(err)
	}
	m, err := monitoring.New(monitoring.Config{StoragePath: t.TempDir(), Log: quiet}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	m.UseBots(eng)
	e.g.Monitor = m

	hcg := humancheck.New()
	st := humancheck.NewState(time.Now())
	st.Entries["shop.example"] = &humancheck.Entry{
		Policy: hc.Policy{
			Website: "shop.example",
			Mode:    hc.ModeAlways,
		},
	}
	hcg.Store(st)
	e.g.HumanCheck = hcg

	// Verified Googlebot (real Google IP + Googlebot UA) skips the interstitial.
	res := e.do(t, "GET", "/", "", "", map[string]string{
		"X-Forwarded-For": googleIP,
		"User-Agent":      uaGooglebot,
		"Accept":          "text/html",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("verified Googlebot status = %d, want 200", res.StatusCode)
	}

	// Spoofed Googlebot from an unrelated IP is challenged (403 interstitial).
	res = e.do(t, "GET", "/", "", "", map[string]string{
		"X-Forwarded-For": otherIP,
		"User-Agent":      uaGooglebot,
		"Accept":          "text/html",
	})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("spoofed Googlebot status = %d, want 403", res.StatusCode)
	}

	// Ordinary browser without clearance is challenged and counted as Challenged (not BlockedBehaviour).
	res = e.do(t, "GET", "/", "", "", map[string]string{
		"X-Forwarded-For": "203.0.113.51",
		"User-Agent":      uaFirefox,
		"Accept":          "text/html",
	})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("browser status = %d, want 403", res.StatusCode)
	}

	c := liveCounters(t, m)
	if c.Challenged != 2 || c.BlockedBehaviour != 0 || c.Forwarded != 1 {
		t.Fatalf("counters = %+v, want Challenged=2 BlockedBehaviour=0 Forwarded=1", c)
	}
}

// Regression test for contracts/website-scope.md precedence:
// operator own IP > operator/agent manual block > website own IP > website manual block > rate limits.
func TestWebsiteScopeAllowlistPrecedenceAgainstManualBlocks(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	e.g.siteID = func(string) string { return "shop.example" }

	b := config.Behaviour{PresetLimits: config.BehaviourOff}
	for _, id := range config.ScenarioIDs {
		b.Scenarios.Get(id).Mode = config.BehaviourObserve
	}
	b.RateLimits = []config.RateLimit{{ID: "rl", Route: "/rl", Limit: 1, Per: "1m", Burst: 1, Mode: config.BehaviourBlock}}
	beh := behaviour.New(behaviour.Config{Behaviour: b, InstalledAt: time.Now().Add(-60 * 24 * time.Hour)})
	e.g.Behaviour = beh

	al := allowlist.New()
	opIP := netip.MustParseAddr("203.0.113.10")
	siteIP := netip.MustParseAddr("203.0.113.20")
	siteIPFree := netip.MustParseAddr("203.0.113.21")
	if errs := al.Set([]store.AllowEntry{
		{ID: "op-1", IP: opIP.String(), Level: allowlist.NoBlock},
		{ID: "site-1", Website: "shop.example", IP: siteIP.String(), Level: allowlist.NoBlock},
		{ID: "site-2", Website: "shop.example", IP: siteIPFree.String(), Level: allowlist.NoBlock},
	}); len(errs) > 0 {
		t.Fatalf("allowlist set errors: %v", errs)
	}
	e.g.Allow = al

	// Website-scoped manual block on siteIPFree should be beaten by its website own IP.
	sb := behaviour.NewWebsiteBlockList()
	sb.Set([]behaviour.WebsiteBlock{
		{ID: "wb-1", Website: "shop.example", IP: siteIPFree.String()},
	})
	e.g.SiteBlocks = sb

	// Operator manual blocks on both opIP and siteIP.
	now := time.Now()
	beh.SetAgentBlock(behaviour.AgentBlock{IP: opIP, Source: behaviour.DashboardSource, Duration: time.Hour, Incident: "OP11-OP11", Time: now})
	beh.SetAgentBlock(behaviour.AgentBlock{IP: siteIP, Source: behaviour.DashboardSource, Duration: time.Hour, Incident: "ST22-ST22", Time: now})

	// 1. Operator own IP beats operator manual block.
	if res := e.do(t, "GET", "/", "", "", map[string]string{"X-Forwarded-For": opIP.String()}); res.StatusCode != http.StatusOK {
		t.Fatalf("operator own IP under operator manual block: status = %d, want 200", res.StatusCode)
	}
	// 2. Operator manual block beats website-scoped own IP.
	if res := e.do(t, "GET", "/", "", "", map[string]string{"X-Forwarded-For": siteIP.String()}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("website own IP under operator manual block: status = %d, want 403", res.StatusCode)
	}
	// 3. Website own IP beats website manual block and rate limits.
	for i := 0; i < 3; i++ {
		if res := e.do(t, "GET", "/rl", "", "", map[string]string{"X-Forwarded-For": siteIPFree.String()}); res.StatusCode != http.StatusOK {
			t.Fatalf("website own IP request %d under website block & rate limit: status = %d, want 200", i, res.StatusCode)
		}
	}
}

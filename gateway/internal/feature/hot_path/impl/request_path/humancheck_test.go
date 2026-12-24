package request_path

import (
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	allowlist_contract "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	allowlist_for_hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/for_hot_path"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	behaviourconfig "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	bots_config "github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	humancheck_contract "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// Regression tests for contracts/human-check.md §2.3 (verified good bots skip
// browser verification) and monitoring.Challenged counting.
func TestHumanCheckGoodBotBypassAndChallengedCounter(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	e.g.Attribution.WebsiteOfHost = func(string) string { return "shop.example" }

	eng, err := bots.NewBotDetector(bots_config.BotsConfig{}, func() time.Time { return crawlerClock })
	if err != nil {
		t.Fatal(err)
	}
	m, err := impl.NewMonitor(impl.MonitorConfig{StoragePath: t.TempDir(), Log: quiet}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	m.UseBots(eng)
	alsoUse(e.g, Modules{Finished: []hot_path.FinishedStage{m}})

	hcg := humancheck.NewHumanCheckState()
	st := humancheck.NewPersistentHumanCheckState(time.Now())
	st.Entries["shop.example"] = &humancheck_contract.StoredHumanCheckPolicy{
		Policy: hc.Policy{
			Website: "shop.example",
			Mode:    hc.ModeAlways,
		},
	}
	hcg.PutInForce(st)
	alsoUse(e.g, Modules{HumanCheck: humanCheckStage(t, hcg, eng)})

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

// humanCheckFunc is a stage that answers /check itself and asks f for the rest.
type humanCheckFunc func(r *http.Request, facts hot_path.RequestFacts, overObservedLimit bool) hot_path.StageResult

func (f humanCheckFunc) AnswerEndpoint(r *http.Request, _ hot_path.RequestFacts) hot_path.StageResult {
	if r.URL.Path != "/check" {
		return hot_path.StageResult{}
	}
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []string{"human_check:verify"}, Endpoint: true, Write: func(w http.ResponseWriter, r *http.Request) int {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Read", string(b))
		w.WriteHeader(http.StatusNoContent)
		return http.StatusNoContent
	}}
}

func (f humanCheckFunc) Answer(r *http.Request, facts hot_path.RequestFacts, overObservedLimit bool) hot_path.StageResult {
	return f(r, facts, overObservedLimit)
}

// TestHumanCheckMoments: the endpoints of the stage answer before anything but
// the access lock stops the client; the check comes after all of them, with what the
// behaviour scenarios found.
func TestHumanCheckMoments(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	e.g.Attribution.WebsiteOfHost = func(string) string { return "shop.example" }
	const blocked, limited = "203.0.113.60", "100.64.1.1" // the second is cgnat
	b := behaviourconfig.BehaviourConfig{PresetLimits: config.BehaviourOff}
	for _, id := range config.ScenarioIDs {
		b.Scenarios.Get(id).Mode = config.BehaviourObserve
	}
	b.RateLimits = []config.RateLimit{{ID: "rl", Route: "/rl", Limit: 1, Per: "1m", Burst: 1, Mode: config.BehaviourObserve}}
	useBehaviour(e.g, behaviour_engine.NewEmptyEngine(behaviour_engine.Config{Behaviour: b, InstalledAt: time.Now().Add(-60 * 24 * time.Hour)}))
	blockForWebsite(e.g, blocked_addresses.BlockedAddress{ID: "wb-1", Website: "shop.example", IP: blocked})

	var asked []hot_path.RequestFacts
	var overLimit []bool
	check := humanCheckFunc(func(_ *http.Request, facts hot_path.RequestFacts, overObservedLimit bool) hot_path.StageResult {
		asked, overLimit = append(asked, facts), append(overLimit, overObservedLimit)
		return hot_path.StageResult{}
	})
	alsoUse(e.g, Modules{HumanCheck: check})
	from := func(ip string) map[string]string { return map[string]string{"X-Forwarded-For": ip} }

	if r := e.do(t, "POST", "/check", "text/plain", "42", from(blocked)); r.StatusCode != http.StatusNoContent || r.Header.Get("X-Read") != "42" {
		t.Errorf("endpoint for a blocked client: %d, read %q", r.StatusCode, r.Header.Get("X-Read"))
	}
	if r := e.do(t, "GET", "/", "", "", from(blocked)); r.StatusCode != http.StatusForbidden || len(asked) != 0 {
		t.Errorf("a blocked client: %d, asked %v", r.StatusCode, asked)
	}
	for range 3 {
		e.do(t, "GET", "/rl", "", "", from(limited))
	}
	if len(asked) != 3 || overLimit[0] || !overLimit[2] || asked[2].Geo.NetClass != "cgnat" {
		t.Errorf("the rate limit hit is not told: %v, %+v", overLimit, asked)
	}
	if q := asked[0]; q.Website != "shop.example" || q.Client.String() != limited || q.FromOwnAddress() || q.Start.IsZero() {
		t.Errorf("the request is told as %+v", q)
	}

	// A crawler the website blocks still reaches the endpoints, and no more.
	ce, c, _ := crawlerEnv(t, decide.ModeAutoblock, blockTraining())
	asked = nil
	alsoUse(ce.g, Modules{Crawlers: c.CrawlerStage(), HumanCheck: check})
	if r := ce.do(t, "POST", "/check", "", "", map[string]string{"User-Agent": uaGPTBot}); r.StatusCode != http.StatusNoContent {
		t.Errorf("endpoint for a blocked crawler: %d", r.StatusCode)
	}
	if r := crawlerReq(ce, t, uaGPTBot, otherIP); r.StatusCode != http.StatusForbidden || len(asked) != 0 {
		t.Errorf("a blocked crawler: %d, asked %v", r.StatusCode, asked)
	}

	// The access lock comes before both.
	alsoUse(e.g, Modules{HumanCheck: check, AccessLock: stageFunc(func(*http.Request) hot_path.StageResult {
		return hot_path.StageResult{Outcome: hot_path.Answered, Write: func(w http.ResponseWriter, _ *http.Request) int { w.WriteHeader(503); return 503 }}
	})})
	if r := e.do(t, "POST", "/check", "", "", from(limited)); r.StatusCode != 503 {
		t.Errorf("the access lock and an endpoint: %d, want the lock", r.StatusCode)
	}
}

// Regression test for contracts/website-scope.md precedence:
// operator own IP > operator/agent manual block > website own IP > website manual block > rate limits.
func TestWebsiteScopeAllowlistPrecedenceAgainstManualBlocks(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	e.g.Attribution.WebsiteOfHost = func(string) string { return "shop.example" }

	b := behaviourconfig.BehaviourConfig{PresetLimits: config.BehaviourOff}
	for _, id := range config.ScenarioIDs {
		b.Scenarios.Get(id).Mode = config.BehaviourObserve
	}
	b.RateLimits = []config.RateLimit{{ID: "rl", Route: "/rl", Limit: 1, Per: "1m", Burst: 1, Mode: config.BehaviourBlock}}
	beh := behaviour_engine.NewEmptyEngine(behaviour_engine.Config{Behaviour: b, InstalledAt: time.Now().Add(-60 * 24 * time.Hour)})

	al := allowlist.NewAllowlistState()
	opIP := netip.MustParseAddr("203.0.113.10")
	siteIP := netip.MustParseAddr("203.0.113.20")
	siteIPFree := netip.MustParseAddr("203.0.113.21")
	if errs := al.ReplaceEntries([]store.AllowEntry{
		{ID: "op-1", IP: opIP.String(), Level: allowlist_contract.AllowNoBlock},
		{ID: "site-1", Website: "shop.example", IP: siteIP.String(), Level: allowlist_contract.AllowNoBlock},
		{ID: "site-2", Website: "shop.example", IP: siteIPFree.String(), Level: allowlist_contract.AllowNoBlock},
	}); len(errs) > 0 {
		t.Fatalf("allowlist set errors: %v", errs)
	}
	alsoUse(e.g, Modules{Allowlist: allowlist_for_hot_path.NewAllowlistStage(al)})

	// Website-scoped manual block on siteIPFree should be beaten by its website own IP.
	useBehaviour(e.g, beh)
	blockForWebsite(e.g, blocked_addresses.BlockedAddress{ID: "wb-1", Website: "shop.example", IP: siteIPFree.String()})

	// Operator manual blocks on both opIP and siteIP.
	now := time.Now()
	beh.SetAgentBlock(behaviour.NewBlock{Client: opIP, By: behaviour.BlockByHand, Duration: time.Hour, Time: now}, "OP11-OP11")
	beh.SetAgentBlock(behaviour.NewBlock{Client: siteIP, By: behaviour.BlockByHand, Duration: time.Hour, Time: now}, "ST22-ST22")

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

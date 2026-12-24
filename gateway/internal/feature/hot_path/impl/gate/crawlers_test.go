package gate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	behaviourconfig "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	bots_config "github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	crawlers_contract "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	crawlers "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	humancheck_contract "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// FEAT-07: crawler control in the gate.

const (
	uaGPTBot    = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"
	uaGooglebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	uaFirefox   = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"
	// googleIP is inside the shipped Googlebot ranges, otherIP outside.
	googleIP = "66.249.66.1"
	otherIP  = "203.0.113.50"

	crawlerBody = "This website does not allow this crawler.\n"
)

// crawlerClock is inside the 30 days of the shipped range snapshot, so the
// impersonator tests do not depend on the day they run.
var crawlerClock = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)

// crawlerEnv is a gate in mode with a monitor and the crawler policy p on
// shop.example (nil: no policy at all).
func crawlerEnv(t *testing.T, mode string, p *cc.Policy) (*tenv, *crawlers.CrawlersState, *impl.Monitor) {
	t.Helper()
	e := newEnv(t, mode)
	e.g.siteID = func(string) string { return "shop.example" }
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
	alsoUse(e.g, Modules{Monitoring: m})
	c := crawlers.NewCrawlersState(&bots.BotsService{BotDetector: eng}, time.Now())
	if p != nil {
		st := crawlers.NewPersistentCrawlersState()
		st.Entries["shop.example"] = &crawlers_contract.StoredPolicy{Policy: *p, Actor: cc.ActorDashboard}
		if unk := c.ReplacePolicies(st); len(unk) > 0 {
			t.Fatalf("unknown bots %v", unk)
		}
	}
	alsoUse(e.g, Modules{Crawlers: c.CrawlerStage(), Bots: eng})
	return e, c, m
}

// botID is the id of a bot in the catalogue c has.
func botID(t *testing.T, c *crawlers.CrawlersState, name string) uint16 {
	t.Helper()
	id, ok := c.BotCatalogue().BotID(name)
	if !ok {
		t.Fatalf("no bot %s", name)
	}
	return id
}

func crawlerReq(e *tenv, t *testing.T, ua, ip string) *http.Response {
	t.Helper()
	return e.do(t, "GET", "/blog/hallo", "", "", map[string]string{"User-Agent": ua, "X-Forwarded-For": ip})
}

func blockTraining() *cc.Policy {
	return &cc.Policy{Categories: map[string]string{"ai_training": cc.Block}}
}

func TestCrawlerBlockedInAutoblock(t *testing.T) {
	e, c, m := crawlerEnv(t, decide.ModeAutoblock, blockTraining())
	r := crawlerReq(e, t, uaGPTBot, otherIP)
	if r.StatusCode != 403 || r.Header.Get("X-Test-Body") != crawlerBody || r.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("gptbot: %d %q %v", r.StatusCode, r.Header.Get("X-Test-Body"), r.Header)
	}
	if n := e.hits.Load(); n != 0 {
		t.Fatalf("%d requests reached the app", n)
	}
	// Browsers and other categories pass.
	for _, ua := range []string{uaFirefox, uaGooglebot, "", "curl/8.5.0", "Mozilla/5.0 (compatible; UnknownCrawler/1.0)"} {
		if r := crawlerReq(e, t, ua, otherIP); r.StatusCode != 200 {
			t.Fatalf("%q: %d", ua, r.StatusCode)
		}
	}
	cnt := liveCounters(t, m)
	if cnt.BlockedCrawler != 1 || cnt.Stopped != 1 || cnt.Detections != 0 || cnt.WouldBlock != 0 || !cnt.Check() {
		t.Fatalf("counters: %+v", cnt)
	}
	got := c.OutcomesOf("shop.example")
	if len(got) != 1 || got[0].Bot != botID(t, c, "gptbot") || got[0].Blocked != 1 || got[0].WouldBlock != 0 {
		t.Fatalf("crawler counts: %+v", got)
	}
	// No incident for a blocked crawler.
	e.g.FlushIncidents(t.Context())
	n, err := e.st.CountIncidents(t.Context(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), "")
	if err != nil || n != 0 {
		t.Fatalf("%d incidents (%v)", n, err)
	}
}

func TestCrawlerObserveOnlyRecords(t *testing.T) {
	e, c, m := crawlerEnv(t, decide.ModeObserve, blockTraining())
	for i := 0; i < 3; i++ {
		if r := crawlerReq(e, t, uaGPTBot, otherIP); r.StatusCode != 200 {
			t.Fatalf("observe: %d", r.StatusCode)
		}
	}
	if n := e.hits.Load(); n != 3 {
		t.Fatalf("%d requests reached the app", n)
	}
	cnt := liveCounters(t, m)
	if cnt.WouldBlock != 3 || cnt.Forwarded != 3 || cnt.BlockedCrawler != 0 || cnt.Detections != 0 || !cnt.Check() {
		t.Fatalf("counters: %+v", cnt)
	}
	if got := c.OutcomesOf("shop.example"); len(got) != 1 || got[0].WouldBlock != 3 || got[0].Blocked != 0 {
		t.Fatalf("crawler counts: %+v", got)
	}
}

func TestCrawlerAllowlistedOnlyRecords(t *testing.T) {
	e, c, _ := crawlerEnv(t, decide.ModeAutoblock, blockTraining())
	e.allow.ReplaceEntries([]store.AllowEntry{{ID: "a", IP: otherIP, Label: "büro", Level: allowlist.AllowNoBlock, Expires: "never"}})
	if r := crawlerReq(e, t, uaGPTBot, otherIP); r.StatusCode != 200 {
		t.Fatalf("allowlisted: %d", r.StatusCode)
	}
	if got := c.OutcomesOf("shop.example"); len(got) != 1 || got[0].WouldBlock != 1 {
		t.Fatalf("crawler counts: %+v", got)
	}
}

func TestCrawlerImpersonators(t *testing.T) {
	e, _, _ := crawlerEnv(t, decide.ModeAutoblock, &cc.Policy{Bots: map[string]string{"googlebot": cc.Allow}, Impersonators: cc.Block})
	if r := crawlerReq(e, t, uaGooglebot, otherIP); r.StatusCode != 403 {
		t.Fatalf("impersonator: %d", r.StatusCode)
	}
	if r := crawlerReq(e, t, uaGooglebot, googleIP); r.StatusCode != 200 {
		t.Fatalf("real googlebot: %d", r.StatusCode)
	}
	// A browser is no crawler, also with impersonators block.
	if r := crawlerReq(e, t, uaFirefox, otherIP); r.StatusCode != 200 {
		t.Fatalf("browser: %d", r.StatusCode)
	}
}

func TestCrawlerOverridePrecedence(t *testing.T) {
	e, _, _ := crawlerEnv(t, decide.ModeAutoblock, &cc.Policy{Categories: map[string]string{"ai_training": cc.Block, "search_engine": cc.Allow},
		Bots: map[string]string{"gptbot": cc.Allow, "googlebot": cc.Block}})
	if r := crawlerReq(e, t, uaGPTBot, otherIP); r.StatusCode != 200 {
		t.Fatalf("gptbot allowed by its own rule: %d", r.StatusCode)
	}
	if r := crawlerReq(e, t, "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", otherIP); r.StatusCode != 403 {
		t.Fatalf("claudebot by its category: %d", r.StatusCode)
	}
	if r := crawlerReq(e, t, uaGooglebot, googleIP); r.StatusCode != 403 {
		t.Fatalf("googlebot blocked by its own rule: %d", r.StatusCode)
	}
}

// A website without a policy, or with one that only allows, behaves exactly
// as before: same answers, same counters, same events.
func TestCrawlerDefaultUnchanged(t *testing.T) {
	run := func(p *cc.Policy, with bool) (codes []int, events int, cnt string) {
		e, _, m := crawlerEnv(t, decide.ModeAutoblock, p)
		if !with {
			alsoUse(e.g, Modules{})
		}
		for _, ua := range []string{uaGPTBot, uaGooglebot, uaFirefox, "", "curl/8.5.0"} {
			codes = append(codes, crawlerReq(e, t, ua, otherIP).StatusCode)
			codes = append(codes, e.do(t, "GET", "/blog/hallo"+sqli[1:], "", "", map[string]string{"User-Agent": ua}).StatusCode)
		}
		c := liveCounters(t, m)
		c.BytesIn, c.BytesOut = 0, 0
		return codes, len(e.events(t, store.EventFilter{})), stringOf(c)
	}
	baseCodes, baseEvents, baseCnt := run(nil, false)
	for _, p := range []*cc.Policy{nil, {}, {Categories: map[string]string{"ai_training": cc.Allow}, Bots: map[string]string{"gptbot": cc.Allow}, Impersonators: cc.Allow}} {
		codes, events, cnt := run(p, true)
		if stringOf(codes) != stringOf(baseCodes) || events != baseEvents || cnt != baseCnt {
			t.Fatalf("policy %+v changed the gate:\n%v %d %s\n%v %d %s", p, codes, events, cnt, baseCodes, baseEvents, baseCnt)
		}
	}
}

// A crawler that would only be blocked writes no event of its own: it is
// sampled like an unremarkable request, so a crawler cannot fill the store.
func TestCrawlerWouldBlockSampled(t *testing.T) {
	e, _, _ := crawlerEnv(t, decide.ModeObserve, blockTraining())
	e.g.SetSettings(Settings{Mode: decide.ModeObserve, Limits: e.g.Settings().Limits, EvalTimeout: time.Second, Resolver: e.g.Settings().Resolver,
		EventsPerSecond: -1, SampleRate: 1e-9})
	for i := 0; i < 20; i++ {
		crawlerReq(e, t, uaGPTBot, otherIP)
	}
	for _, ev := range e.events(t, store.EventFilter{}) {
		if ev.Outcome == decide.WouldBlock {
			t.Fatalf("crawler would_block wrote an event: %+v", ev)
		}
	}
}

// With monitoring off the gate knows the crawlers all the same: it asks the bot
// catalogue.
func TestCrawlerWithoutMonitor(t *testing.T) {
	e, c, _ := crawlerEnv(t, decide.ModeAutoblock, &cc.Policy{Categories: map[string]string{"ai_training": cc.Block}, Impersonators: cc.Block})
	withoutMonitoring(e.g)
	if r := crawlerReq(e, t, uaGPTBot, otherIP); r.StatusCode != 403 {
		t.Fatalf("gptbot: %d", r.StatusCode)
	}
	if r := crawlerReq(e, t, uaGooglebot, otherIP); r.StatusCode != 403 {
		t.Fatalf("impersonator: %d", r.StatusCode)
	}
	if r := crawlerReq(e, t, uaGooglebot, googleIP); r.StatusCode != 200 {
		t.Fatalf("googlebot: %d", r.StatusCode)
	}
	if r := crawlerReq(e, t, uaFirefox, otherIP); r.StatusCode != 200 {
		t.Fatalf("browser: %d", r.StatusCode)
	}
	a := netip.MustParseAddr(otherIP)
	known := c.BotCatalogue()
	if n := testing.AllocsPerRun(200, func() {
		id, _ := known.MatchUA(uaGPTBot)
		_ = c.CompiledPolicyOf("shop.example").BlockingRule(id, a)
	}); n != 0 {
		t.Fatalf("%.1f allocations", n)
	}
}

func TestCrawlerHeadNoBody(t *testing.T) {
	e, _, _ := crawlerEnv(t, decide.ModeAutoblock, blockTraining())
	r := e.do(t, "HEAD", "/", "", "", map[string]string{"User-Agent": uaGPTBot, "X-Forwarded-For": otherIP})
	if r.StatusCode != 403 || r.Header.Get("X-Test-Body") != "" {
		t.Fatalf("HEAD: %d %q", r.StatusCode, r.Header.Get("X-Test-Body"))
	}
}

// The request path: CrawlerPolicy, BotOf and Match do not allocate.
func TestCrawlerHotPathNoAlloc(t *testing.T) {
	_, c, _ := crawlerEnv(t, decide.ModeAutoblock, &cc.Policy{Categories: map[string]string{"ai_training": cc.Block}, Impersonators: cc.Block})
	known := c.BotCatalogue()
	a := netip.MustParseAddr(otherIP)
	for _, ua := range []string{uaGPTBot, uaGooglebot, uaFirefox} {
		known.MatchUA(ua) // fill the UA cache
		var asked crawlers_contract.CalledFromHotPath = c
		n := testing.AllocsPerRun(200, func() {
			t := asked.CrawlerPolicy("shop.example")
			_ = t.Match(asked.BotOf(ua), a)
			_ = asked.CrawlerPolicy("other.example")
		})
		if n != 0 {
			t.Fatalf("%q: %.1f allocations", ua, n)
		}
	}
}

// The whole stage in the gate allocates nothing for a request it lets go on,
// one that only would be blocked included. With monitoring off too.
func TestCrawlerStopNoAlloc(t *testing.T) {
	e, c, _ := crawlerEnv(t, decide.ModeObserve, blockTraining())
	for _, monitor := range []bool{true, false} {
		if !monitor {
			withoutMonitoring(e.g)
		}
		for _, ua := range []string{uaGPTBot, uaGooglebot, uaFirefox} {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("User-Agent", ua)
			ri := &reqInfo{mods: e.g.mods.Load(), facts: hot_path.RequestFacts{Website: "shop.example", Mode: decide.ModeObserve, Client: netip.MustParseAddr(otherIP)}}
			e.g.crawlerStop(nil, r, ri) // fill the caches
			if n := testing.AllocsPerRun(200, func() { e.g.crawlerStop(nil, r, ri) }); n != 0 {
				t.Errorf("monitor %v, %q: %.1f allocations", monitor, ua, n)
			}
			if hit := ri.crawler == crawlerWould; hit != (ua == uaGPTBot) {
				t.Errorf("%q: would be blocked %v", ua, hit)
			}
		}
	}
	if got := c.OutcomesOf("shop.example"); len(got) != 1 || got[0].WouldBlock == 0 || got[0].Blocked != 0 {
		t.Errorf("counts %+v", got)
	}
}

// The decision of a request that would have been blocked names the rule the
// policy matched.
func TestCrawlerSources(t *testing.T) {
	for want, policy := range map[string]*cc.Policy{
		"crawler:bot":          {Bots: map[string]string{"googlebot": cc.Block}},
		"crawler:category":     {Categories: map[string]string{"search_engine": cc.Block}},
		"crawler:impersonator": {Impersonators: cc.Block},
	} {
		e, _, _ := crawlerEnv(t, decide.ModeObserve, policy)
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", uaGooglebot)
		ri := &reqInfo{mods: e.g.mods.Load(), facts: hot_path.RequestFacts{Website: "shop.example", Mode: decide.ModeObserve, Client: netip.MustParseAddr(otherIP)}}
		ri.decision.Outcome = decide.Passed
		if e.g.crawlerStop(nil, r, ri) || !crawlerOutcome(ri) || !slices.Equal(ri.decision.Sources, []string{want}) {
			t.Errorf("%+v, want would_block by %s", ri.decision, want)
		}
	}
}

// The catalogue of the gate, with monitoring off and in a build without the
// module schild.crawlers: an impersonator is known, and a verified search
// engine passes the browser check.
func TestBotsWithoutMonitorAndModule(t *testing.T) {
	e, c, _ := crawlerEnv(t, decide.ModeAutoblock, nil)
	withoutMonitoring(e.g)
	alsoUse(e.g, Modules{})
	useBehaviour(e.g, behaviour_engine.NewEmptyEngine(behaviour_engine.Config{Behaviour: behaviourconfig.BehaviourConfig{PresetLimits: config.BehaviourOff}, InstalledAt: time.Now()}))
	for ip, want := range map[string]bool{googleIP: false, otherIP: true} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", uaGooglebot)
		ri := &reqInfo{mods: e.g.mods.Load(), facts: hot_path.RequestFacts{Client: netip.MustParseAddr(ip)}}
		if got := e.g.behaviourRequest(r, ri).FalseBot; got != want {
			t.Errorf("googlebot from %s: impersonator %v, want %v", ip, got, want)
		}
	}
	useBehaviour(e.g, nil)
	hcg, st := humancheck.NewHumanCheckState(), humancheck.NewPersistentHumanCheckState(time.Now())
	st.Entries["shop.example"] = &humancheck_contract.StoredHumanCheckPolicy{Policy: hc.Policy{Website: "shop.example", Mode: hc.ModeAlways}}
	hcg.PutInForce(st)
	alsoUse(e.g, Modules{HumanCheck: humanCheckStage(t, hcg, c.BotCatalogue().(*bots.BotsService).BotDetector)})
	for ip, want := range map[string]int{googleIP: 200, otherIP: 403} {
		res := e.do(t, "GET", "/", "", "", map[string]string{"X-Forwarded-For": ip, "User-Agent": uaGooglebot, "Accept": "text/html"})
		if res.StatusCode != want {
			t.Errorf("browser check, googlebot from %s: %d, want %d", ip, res.StatusCode, want)
		}
	}
	// Without the module schild.bots nobody is verified and nobody pretends.
	noBots := NoModules()
	noBots.WAF, noBots.Geo, noBots.HumanCheck = e.g.mods.Load().WAF, e.g.mods.Load().Geo, humanCheckStage(t, hcg, nil)
	e.g.UseModules(noBots)
	if res := e.do(t, "GET", "/", "", "", map[string]string{"X-Forwarded-For": googleIP, "User-Agent": uaGooglebot, "Accept": "text/html"}); res.StatusCode != 403 {
		t.Errorf("browser check without a bot catalogue: %d, want 403", res.StatusCode)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", uaGooglebot)
	useBehaviour(e.g, behaviour_engine.NewEmptyEngine(behaviour_engine.Config{Behaviour: behaviourconfig.BehaviourConfig{PresetLimits: config.BehaviourOff}, InstalledAt: time.Now()}))
	if e.g.behaviourRequest(r, &reqInfo{mods: e.g.mods.Load(), facts: hot_path.RequestFacts{Client: netip.MustParseAddr(otherIP)}}).FalseBot {
		t.Error("an impersonator without a bot catalogue")
	}
}

// BenchmarkCrawlerCheck is the work crawlerStop adds to a request of a
// website with a policy: the table lookup, the bot id from the UA cache and
// the rule (with the impersonator check).
func BenchmarkCrawlerCheck(b *testing.B) {
	eng, err := bots.NewBotDetector(bots_config.BotsConfig{}, func() time.Time { return crawlerClock })
	if err != nil {
		b.Fatal(err)
	}
	c := crawlers.NewCrawlersState(&bots.BotsService{BotDetector: eng}, time.Now())
	st := crawlers.NewPersistentCrawlersState()
	for _, w := range []string{"shop.example", "blog.example", "verein.example"} {
		st.Entries[w] = &crawlers_contract.StoredPolicy{Policy: cc.Policy{Categories: map[string]string{"ai_training": cc.Block}, Impersonators: cc.Block}}
	}
	c.ReplacePolicies(st)
	a := netip.MustParseAddr(otherIP)
	for _, tc := range []struct{ name, ua string }{{"browser", uaFirefox}, {"gptbot", uaGPTBot}, {"googlebot", uaGooglebot}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if t := c.CompiledPolicyOf("shop.example"); t != nil {
					id, _ := eng.MatchUA(tc.ua)
					_ = t.BlockingRule(id, a)
				}
			}
		})
	}
	b.Run("no-policy", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if t := c.CompiledPolicyOf("other.example"); t != nil {
				id, _ := eng.MatchUA(uaFirefox)
				_ = t.BlockingRule(id, a)
			}
		}
	})
}

func stringOf(v any) string { return fmt.Sprint(v) }

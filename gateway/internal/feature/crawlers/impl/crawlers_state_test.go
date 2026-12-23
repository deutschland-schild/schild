package impl

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	contractbots "github.com/deutschland-schild/schild/contract/bots"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	bots_contract "github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	bots_config "github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
)

var clock = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)

// ruleName returns the contract name of a rule of a CompiledPolicy.
func ruleName(r uint8) string {
	names := [...]string{cc.RuleNone, cc.RuleBot, cc.RuleCategory, cc.RuleImpersonator}
	if int(r) >= len(names) {
		return cc.RuleNone
	}
	return names[r]
}

func engine(t testing.TB) *bots.BotsService {
	t.Helper()
	e, err := bots.NewBotDetector(bots_config.BotsConfig{}, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	return &bots.BotsService{BotDetector: e}
}

func control(t testing.TB, p cc.Policy) (*CrawlersState, *CompiledPolicy) {
	t.Helper()
	c := NewCrawlersState(engine(t), clock)
	st := NewPersistentCrawlersState()
	st.Entries["shop.example"] = &crawlers.StoredPolicy{Policy: p}
	c.ReplacePolicies(st)
	return c, c.CompiledPolicyOf("shop.example")
}

// The compiled policy answers exactly what contract/crawlers.RuleFor says,
// for every catalogue bot, under random policies.
func TestTableMatchesContract(t *testing.T) {
	e := engine(t)
	rng := rand.New(rand.NewPCG(57, 2026))
	cat := e.Catalogue()
	a := netip.MustParseAddr("203.0.113.50")
	for round := 0; round < 200; round++ {
		p := cc.Policy{Categories: map[string]string{}, Bots: map[string]string{}}
		for _, c := range contractbots.Categories {
			switch rng.IntN(3) {
			case 0:
				p.Categories[c] = cc.Block
			case 1:
				p.Categories[c] = cc.Allow
			}
		}
		for i := 0; i < rng.IntN(20); i++ {
			b := cat.Bots[rng.IntN(len(cat.Bots))]
			p.Bots[b.ID] = []string{cc.Allow, cc.Block}[rng.IntN(2)]
		}
		if rng.IntN(2) == 0 {
			p.Impersonators = cc.Block
		}
		c := NewCrawlersState(e, clock)
		st := NewPersistentCrawlersState()
		st.Entries["w"] = &crawlers.StoredPolicy{Policy: p}
		c.ReplacePolicies(st)
		tb := c.CompiledPolicyOf("w")
		if (tb != nil) != p.Blocks() {
			t.Fatalf("table %v, blocks %v (%+v)", tb != nil, p.Blocks(), p)
		}
		for id := 1; id <= e.NumBots(); id++ {
			b := e.Bot(uint16(id))
			want := cc.RuleFor(p, b.ID, b.Category, bots.VerificationName(e.Verify(uint16(id), a)))
			if got := ruleName(tb.BlockingRule(uint16(id), a)); got != want {
				t.Fatalf("round %d, %s (%s): %s, want %s", round, b.ID, b.Category, got, want)
			}
		}
		if tb.BlockingRule(0, a) != ruleNone {
			t.Fatal("no catalogue entry is never blocked")
		}
	}
}

func TestOverridePrecedence(t *testing.T) {
	e := engine(t)
	_, tb := control(t, cc.Policy{Categories: map[string]string{"ai_training": cc.Block}, Bots: map[string]string{"gptbot": cc.Allow, "bingbot": cc.Block}, Impersonators: cc.Block})
	other := netip.MustParseAddr("203.0.113.50")
	google := netip.MustParseAddr("66.249.66.1")
	for _, tc := range []struct {
		bot  string
		a    netip.Addr
		want uint8
	}{
		{"gptbot", other, ruleImpersonator}, // allowed, but outside OpenAI's ranges
		{"ccbot", other, ruleImpersonator},  // its category blocks, and it is outside its ranges
		{"claudebot", other, ruleCategory},  // no ranges: never an impersonator
		{"bingbot", other, ruleImpersonator},
		{"googlebot", google, ruleNone},
		{"googlebot", other, ruleImpersonator},
		{"chatgpt-user", other, ruleImpersonator},
	} {
		if got := tb.BlockingRule(e.ID(tc.bot), tc.a); got != tc.want {
			t.Errorf("%s from %s: %s, want %s", tc.bot, tc.a, ruleName(got), ruleName(tc.want))
		}
	}
	_, tb = control(t, cc.Policy{Categories: map[string]string{"ai_training": cc.Block}, Bots: map[string]string{"gptbot": cc.Allow, "bingbot": cc.Block}})
	for bot, want := range map[string]uint8{"gptbot": ruleNone, "ccbot": ruleCategory, "bingbot": ruleBot, "googlebot": ruleNone} {
		if got := tb.BlockingRule(e.ID(bot), other); got != want {
			t.Errorf("%s: %s, want %s", bot, ruleName(got), ruleName(want))
		}
	}
}

// A policy that only allows compiles to nothing: the gate does nothing.
func TestNoTableWithoutBlock(t *testing.T) {
	for _, p := range []cc.Policy{{}, {Categories: map[string]string{"ai_training": cc.Allow}}, {Bots: map[string]string{"gptbot": cc.Allow}, Impersonators: cc.Allow},
		{Bots: map[string]string{"gone-from-catalogue": cc.Block}}} {
		c, tb := control(t, p)
		if tb != nil || c.CompiledPolicyOf("other.example") != nil || c.CrawlerPolicy("shop.example") != nil {
			t.Errorf("%+v: table", p)
		}
	}
	var c *CrawlersState
	if c.CompiledPolicyOf("x") != nil {
		t.Error("nil control")
	}
}

func TestUnknownBotsSkipped(t *testing.T) {
	c := NewCrawlersState(engine(t), clock)
	st := NewPersistentCrawlersState()
	st.Entries["w"] = &crawlers.StoredPolicy{Policy: cc.Policy{Categories: map[string]string{"ai_training": cc.Block}, Bots: map[string]string{"gone-bot": cc.Allow}}}
	if unk := c.ReplacePolicies(st); len(unk) != 1 || unk[0] != "gone-bot" {
		t.Fatalf("unknown %v", unk)
	}
	if c.CompiledPolicyOf("w") == nil {
		t.Fatal("the rest of the policy holds")
	}
	// The state in force no longer holds the id, so a change of the policy
	// passes the catalogue check; the caller's state is not changed.
	if _, ok := c.StoredPolicyOf("w").Policy.Bots["gone-bot"]; ok {
		t.Fatal("unknown id still in force")
	}
	if err := c.StoredPolicyOf("w").Policy.Check(c.IsKnownBot); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Entries["w"].Policy.Bots["gone-bot"]; !ok {
		t.Fatal("Set changed its argument")
	}
	if unk := c.ReplacePolicies(c.CurrentPolicies()); unk != nil {
		t.Fatalf("pruned twice: %v", unk)
	}
}

// Counts survive a change of the policy and are kept per website.
func TestCountsCarryOver(t *testing.T) {
	e := engine(t)
	c, tb := control(t, cc.Policy{Categories: map[string]string{"ai_training": cc.Block}})
	id := e.ID("gptbot")
	tb.add(id, outcomeBlocked)
	tb.add(id, outcomeBlocked)
	tb.add(id, outcomeWouldBlock)
	tb.add(0, 7) // ignored
	st := c.CurrentPolicies().clone()
	st.Entries["shop.example"].Policy.Impersonators = cc.Block
	st.Entries["blog.example"] = &crawlers.StoredPolicy{Policy: cc.Policy{Bots: map[string]string{"gptbot": cc.Block}}}
	c.ReplacePolicies(st)
	c.CompiledPolicyOf("shop.example").add(id, outcomeBlocked)
	c.CompiledPolicyOf("blog.example").add(id, outcomeBlocked)
	got := c.OutcomesOf("shop.example")
	if len(got) != 1 || got[0].Bot != id || got[0].Blocked != 3 || got[0].WouldBlock != 1 {
		t.Fatalf("shop counts %+v", got)
	}
	tot := c.totalOutcomes()
	if len(tot) != 1 || tot[0].Blocked != 4 || tot[0].WouldBlock != 1 {
		t.Fatalf("totals %+v", tot)
	}
	if c.OutcomesOf("none.example") != nil {
		t.Fatal("counts of a website without policy")
	}
}

// other is a catalogue with the bots of the build in the reverse order, so every
// id is another one.
func other(t *testing.T) bots_contract.Bots {
	t.Helper()
	c := *engine(t).Catalogue()
	c.Bots = slices.Clone(c.Bots)
	slices.Reverse(c.Bots)
	e, err := bots.NewBotDetectorFromCatalogue(&c, bots_config.BotsConfig{}, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	return &bots.BotsService{BotDetector: e}
}

// Policies need a bot catalogue to block. They follow the one of the config that
// runs, with their tables.
func TestUseBots(t *testing.T) {
	const ua = "Mozilla/5.0 (compatible; GPTBot/1.2)"
	a := netip.MustParseAddr("203.0.113.50")
	c := NewCrawlersState(nil, clock)
	st := NewPersistentCrawlersState()
	st.Entries["w"] = &crawlers.StoredPolicy{Policy: cc.Policy{Bots: map[string]string{"gptbot": cc.Block, "gone-bot": cc.Block}}}
	without := func() {
		t.Helper()
		if unknown := c.ReplacePolicies(st); unknown != nil || c.CompiledPolicyOf("w") != nil || c.IsKnownBot("gptbot") {
			t.Errorf("without a catalogue: unknown %v, table %v", unknown, c.CompiledPolicyOf("w"))
		}
		if p := c.StoredPolicyOf("w").Policy; len(p.Bots) != 2 {
			t.Errorf("the policy lost rules: %+v", p)
		}
	}
	without()
	ids := map[uint16]bool{}
	for _, b := range []bots_contract.Bots{engine(t), other(t)} {
		c.useBotCatalogue(nil)
		without()
		if unknown := c.useBotCatalogue(b); !slices.Equal(unknown, []string{"gone-bot"}) {
			t.Errorf("unknown %v", unknown)
		}
		id, _ := b.MatchUA(ua)
		if want, _ := b.BotID("gptbot"); id != want || c.CompiledPolicyOf("w").BlockingRule(id, a) != ruleBot {
			t.Errorf("GPTBot has the id %d, want %d, rule %d", id, want, c.CompiledPolicyOf("w").BlockingRule(id, a))
		}
		ids[id] = true
	}
	if len(ids) != 2 {
		t.Fatal("both catalogues have the same id, the test shows nothing")
	}
	// Straight from one catalogue to another.
	c.useBotCatalogue(engine(t))
	if id, _ := engine(t).BotID("gptbot"); c.CompiledPolicyOf("w").BlockingRule(id, a) != ruleBot {
		t.Errorf("the table has the ids of the catalogue before")
	}
}

func TestStateClone(t *testing.T) {
	st := NewPersistentCrawlersState()
	st.Entries["w"] = &crawlers.StoredPolicy{Policy: cc.Policy{Categories: map[string]string{"ai_training": cc.Block}}}
	c := st.clone()
	c.Entries["w"].Policy.Categories["seo_tool"] = cc.Block
	if len(st.Entries["w"].Policy.Categories) != 1 {
		t.Fatal("clone shares the policy")
	}
}

func BenchmarkRule(b *testing.B) {
	e := engine(b)
	_, tb := control(b, cc.Policy{Categories: map[string]string{"ai_training": cc.Block}, Impersonators: cc.Block})
	id := e.ID("googlebot")
	a := netip.MustParseAddr("203.0.113.50")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tb.BlockingRule(id, a)
	}
}

package for_hot_path

import (
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// blocksBot7 is a policy on shop.example that blocks the bot 7, and notes what it counts.
type blocksBot7 struct{ counted []bool }

func (b *blocksBot7) CrawlerPolicy(website string) crawlers.CrawlerPolicy {
	if website != "shop.example" {
		return nil
	}
	return b
}

func (b *blocksBot7) BotOf(userAgent string) uint16 {
	if userAgent == "seven" {
		return 7
	}
	return 0
}

func (b *blocksBot7) Match(bot uint16, _ netip.Addr) []string {
	if bot == 7 {
		return []string{"crawler:bot"}
	}
	return nil
}

func (b *blocksBot7) Count(_ uint16, blocked bool) { b.counted = append(b.counted, blocked) }

func TestCrawlerStage(t *testing.T) {
	for _, tc := range []struct {
		name, website, userAgent, mode, own string
		want                                hot_path.StageOutcome
		reason                              string
		counted                             []bool
	}{
		{name: "blocked", website: "shop.example", userAgent: "seven", mode: decide.ModeAutoblock, want: hot_path.Answered, counted: []bool{true}},
		{name: "observed", website: "shop.example", userAgent: "seven", mode: decide.ModeObserve, want: hot_path.WouldHaveBlocked, reason: decide.ReasonGatewayObserve, counted: []bool{false}},
		{name: "own address", website: "shop.example", userAgent: "seven", mode: decide.ModeAutoblock, own: decide.AllowNoBlock, want: hot_path.WouldHaveBlocked, reason: decide.ReasonAllowlist, counted: []bool{false}},
		{name: "no bot", website: "shop.example", userAgent: "browser", mode: decide.ModeAutoblock},
		{name: "no policy", website: "blog.example", userAgent: "seven", mode: decide.ModeAutoblock},
	} {
		policy := &blocksBot7{}
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", tc.userAgent)
		got := NewCrawlerStage(policy).Answer(r, hot_path.RequestFacts{Website: tc.website, Mode: tc.mode, Allowlist: allowlist.OwnAddress{Level: tc.own}})
		if got.Outcome != tc.want || got.Reason != tc.reason || !slices.Equal(policy.counted, tc.counted) {
			t.Errorf("%s: %+v, counted %v", tc.name, got, policy.counted)
		}
		if tc.want != hot_path.GoesOn && !slices.Equal(got.Sources, []string{"crawler:bot"}) {
			t.Errorf("%s: sources %v", tc.name, got.Sources)
		}
	}
}

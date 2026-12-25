package impl

import (
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/contract/allow"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

func TestAnswerCrawler(t *testing.T) {
	const crawler, browser = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)", "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"
	for _, tc := range []struct {
		name, website, userAgent, mode string
		own                            allow.Level
		want                           hot_path.StageOutcome
		reason                         string
		blocked, wouldBlock            uint64
	}{
		{name: "blocked", website: "shop.example", userAgent: crawler, mode: decide.ModeAutoblock, want: hot_path.Answered, blocked: 1},
		{name: "observed", website: "shop.example", userAgent: crawler, mode: decide.ModeObserve, want: hot_path.WouldHaveBlocked, reason: decide.ReasonGatewayObserve, wouldBlock: 1},
		{name: "own address", website: "shop.example", userAgent: crawler, mode: decide.ModeAutoblock, own: allow.NoBlock, want: hot_path.WouldHaveBlocked, reason: decide.ReasonAllowlist, wouldBlock: 1},
		{name: "no bot", website: "shop.example", userAgent: browser, mode: decide.ModeAutoblock},
		{name: "no policy", website: "blog.example", userAgent: crawler, mode: decide.ModeAutoblock},
	} {
		state, _ := control(t, cc.Policy{Bots: map[string]string{"gptbot": cc.Block}})
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", tc.userAgent)
		got := state.AnswerCrawler(r, hot_path.RequestFacts{Website: tc.website, Mode: tc.mode, Client: netip.MustParseAddr("203.0.113.50"), Allowlist: allowlist.OwnAddress{Level: tc.own}})
		var blocked, wouldBlock uint64
		for _, counts := range state.OutcomesOf("shop.example") {
			blocked, wouldBlock = blocked+counts.Blocked, wouldBlock+counts.WouldBlock
		}
		if got.Outcome != tc.want || got.Reason != tc.reason || blocked != tc.blocked || wouldBlock != tc.wouldBlock {
			t.Errorf("%s: %+v, counted %d blocked, %d would have been", tc.name, got, blocked, wouldBlock)
		}
		if tc.want != hot_path.GoesOn && !slices.Equal(got.Sources, []decisions.Source{decisions.NewSource("crawler", "bot")}) {
			t.Errorf("%s: sources %v", tc.name, got.Sources)
		}
	}
}

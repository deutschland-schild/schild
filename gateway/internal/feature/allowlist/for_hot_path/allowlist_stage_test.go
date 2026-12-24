package for_hot_path

import (
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

type entry struct {
	addr           netip.Addr
	website, level string
}

func (e entry) Allowed(addr netip.Addr, website string, _ time.Time) (level string, ofWebsite bool) {
	if addr != e.addr || e.website != "" && website != e.website {
		return "", false
	}
	return e.level, e.website != ""
}

func TestAllowlistStageKnowsTheOwnAddresses(t *testing.T) {
	own, foreign := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")
	ofOperator := entry{addr: own, level: allowlist.AllowBypassWAF}
	ofShop := entry{addr: own, website: "shop.example", level: allowlist.AllowNoBlock}
	for name, c := range map[string]struct {
		entry   entry
		client  netip.Addr
		website string
		want    hot_path.AllowlistFacts
	}{
		"of the operator":        {ofOperator, own, "shop.example", hot_path.AllowlistFacts{Level: decide.AllowBypassWAF}},
		"of the website":         {ofShop, own, "shop.example", hot_path.AllowlistFacts{Level: decide.AllowNoBlock, OfWebsite: true}},
		"of another website":     {ofShop, own, "blog.example", hot_path.AllowlistFacts{}},
		"foreign":                {ofOperator, foreign, "shop.example", hot_path.AllowlistFacts{}},
		"without an own address": {entry{}, own, "shop.example", hot_path.AllowlistFacts{}},
	} {
		got := NewAllowlistStage(c.entry).Lookup(c.client, c.website, time.Now())
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

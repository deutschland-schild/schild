package impl

import (
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func TestLookupKnowsTheOwnAddresses(t *testing.T) {
	own, foreign := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")
	ofOperator := store.AllowEntry{ID: "a", IP: own.String(), Label: "admin", Level: allowlist.AllowBypassWAF, Expires: allow.Never}
	ofShop := store.AllowEntry{ID: "b", Website: "shop.example", IP: own.String(), Label: "office", Level: allowlist.AllowNoBlock, Expires: allow.Never}
	for name, c := range map[string]struct {
		entries []store.AllowEntry
		client  netip.Addr
		website string
		want    allowlist.OwnAddress
	}{
		"of the operator":        {[]store.AllowEntry{ofOperator}, own, "shop.example", allowlist.OwnAddress{Level: allowlist.AllowBypassWAF}},
		"of the website":         {[]store.AllowEntry{ofShop}, own, "shop.example", allowlist.OwnAddress{Level: allowlist.AllowNoBlock, OfWebsite: true}},
		"of another website":     {[]store.AllowEntry{ofShop}, own, "blog.example", allowlist.OwnAddress{}},
		"foreign":                {[]store.AllowEntry{ofOperator}, foreign, "shop.example", allowlist.OwnAddress{}},
		"without an own address": {nil, own, "shop.example", allowlist.OwnAddress{}},
	} {
		l := NewAllowlistState()
		l.ReplaceEntries(c.entries)
		if got := l.Lookup(c.client, c.website, time.Now()); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

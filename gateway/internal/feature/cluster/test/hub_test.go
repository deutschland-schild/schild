//go:build !release

package test

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf_crowdsec"
)

// fakeHub stands for the hub source of a node: what it runs, and what it
// was handed.
type fakeHub struct {
	impl.HubOfGroup
	mu     sync.Mutex
	info   waf_crowdsec.IndexInfo
	gz     []byte
	has    bool
	refuse bool
	took   []waf_crowdsec.IndexInfo
}

func (f *fakeHub) SharedIndex() (waf_crowdsec.IndexInfo, []byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info, f.gz, f.has
}

func (f *fakeHub) WantsIndex(in waf_crowdsec.IndexInfo) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.has || (in.Digest != f.info.Digest && in.FetchedAt > f.info.FetchedAt)
}

func (f *fakeHub) TakeIndex(_ context.Context, in waf_crowdsec.IndexInfo, gz []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.took = append(f.took, in)
	if f.refuse {
		return errors.New("refused by this node's checks")
	}
	f.info, f.gz, f.has = in, gz, true
	return nil
}

func (f *fakeHub) runs() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info.Digest
}

func hubExchangeOf(f *fakeHub) cluster.GroupExchange {
	exchange := impl.NewHubExchange(slog.New(slog.DiscardHandler))
	exchange.Use(f, nil)
	return exchange.GroupExchange()
}

// The node that downloaded a new hub index says so; the other fetches it
// from that node and takes it, once. An older one never comes back.
func TestGroupHandsOnTheHubIndex(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	fa, fb := &fakeHub{}, &fakeHub{}
	group_of_gateways.StateOf(a.H).ReplaceExchange(hubExchangeOf(fa))
	group_of_gateways.StateOf(b.H).ReplaceExchange(hubExchangeOf(fb))
	a.H.WaitFor("the nodes reach each other", func() bool { return group_of_gateways.NodeOf(a.H).Synced() && group_of_gateways.NodeOf(b.H).Synced() })

	first := waf_crowdsec.IndexInfo{Digest: "aaaa", FetchedAt: "2026-11-22T10:00:00Z"}
	fa.mu.Lock()
	fa.info, fa.gz, fa.has = first, []byte("index one"), true
	fa.mu.Unlock()
	b.H.WaitFor("web-2 took the index web-1 downloaded", func() bool { return fb.runs() == "aaaa" })
	fb.mu.Lock()
	if string(fb.gz) != "index one" || len(fb.took) != 1 {
		t.Errorf("web-2 holds %q after %d takes", fb.gz, len(fb.took))
	}
	fb.mu.Unlock()

	// web-2 downloads a newer one: it goes the other way.
	second := waf_crowdsec.IndexInfo{Digest: "bbbb", FetchedAt: "2026-11-22T11:00:00Z"}
	fb.mu.Lock()
	fb.info, fb.gz = second, []byte("index two")
	fb.mu.Unlock()
	a.H.WaitFor("web-1 took the newer index of web-2", func() bool { return fa.runs() == "bbbb" })
	// Both keep saying what they run; nobody takes the older one back.
	b.H.WaitFor("both nodes run the newer index", func() bool { return fa.runs() == "bbbb" && fb.runs() == "bbbb" })
	fb.mu.Lock()
	takes := len(fb.took)
	fb.mu.Unlock()
	if takes != 1 {
		t.Errorf("web-2 took %d indexes, want only the first", takes)
	}
}

// A node whose own checks refuse the index of another keeps what it runs.
func TestGroupNodeKeepsItsHubRulesWhenItRefusesAnothers(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	fa, fb := &fakeHub{}, &fakeHub{refuse: true}
	group_of_gateways.StateOf(a.H).ReplaceExchange(hubExchangeOf(fa))
	group_of_gateways.StateOf(b.H).ReplaceExchange(hubExchangeOf(fb))
	a.H.WaitFor("the nodes reach each other", func() bool { return group_of_gateways.NodeOf(a.H).Synced() && group_of_gateways.NodeOf(b.H).Synced() })
	fa.mu.Lock()
	fa.info, fa.gz, fa.has = waf_crowdsec.IndexInfo{Digest: "aaaa", FetchedAt: "2026-11-22T10:00:00Z"}, []byte("index one"), true
	fa.mu.Unlock()
	b.H.WaitFor("web-2 was handed the index", func() bool {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		return len(fb.took) > 0
	})
	if fb.runs() != "" {
		t.Error("web-2 runs an index its checks refused")
	}
}

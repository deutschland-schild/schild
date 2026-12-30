//go:build !release

package caddymodule_test

import (
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/waf/caddymodule"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// TestRulesOutliveAReload: a reload makes the module anew around the same
// rules. It neither builds them nor disturbs the updates of the hub, and the
// stop of the gateway ends both.
func TestRulesOutliveAReload(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	gateway := h.Gateway.Identity
	module := h.Module[*internal.WAFService]()
	var loops []string
	h.WaitFor("the updates of the hub", func() bool { loops = hubLoops(); return len(loops) > 0 }) // the goroutine has its first turn after the start
	inst := module.Engine.Current()
	if len(loops) != 1 {
		t.Fatalf("after the start: loops %v", loops)
	}
	for range 2 {
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
		now := h.Module[*internal.WAFService]()
		if now == module {
			t.Fatal("the reload kept the module of the config before")
		}
		module = now
		if module.Engine.Current() != inst {
			t.Error("the reload built the rules again")
		}
		if l := hubLoops(); !slices.Equal(l, loops) {
			t.Errorf("after the reload: loops %v, want %v", l, loops)
		}
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if held, l := caddymodule.HoldsState(t, gateway), hubLoops(); held || len(l) != 0 {
		t.Errorf("after the stop: a config holds the state: %v, loops %v", held, l)
	}
}

var goroutine = regexp.MustCompile(`^goroutine (\d+) `)

// hubLoops are the goroutines that update the rules of the hub.
func hubLoops() (ids []string) {
	buf := make([]byte, 16<<20)
	for g := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if m := goroutine.FindStringSubmatch(g); m != nil && strings.Contains(g, "waf_crowdsec.(*Source).Run(") {
			ids = append(ids, m[1])
		}
	}
	return ids
}

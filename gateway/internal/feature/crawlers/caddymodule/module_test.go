package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
)

// Two configs at the same time, as during a reload, share the policies and the
// counts; when the last one is gone, so are they, and so is their collector.
func TestPoliciesLiveAsLongAsAConfig(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	core := modules.SchildCore{Store: st, Metrics: metrics.New(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func() (*CrawlersModule, *crawlers.CrawlersState) {
		t.Helper()
		m := new(CrawlersModule)
		s, err := m.Build(t.Context(), core)
		if err != nil {
			t.Fatal(err)
		}
		return m, s.(*crawlers.Service).CrawlersState
	}
	end := func(m *CrawlersModule) {
		t.Helper()
		if err := m.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	// registered: the counts of c are in the metrics of the gateway.
	registered := func(c *crawlers.CrawlersState) bool {
		err := core.Metrics.Reg.Register(crawlers.Collector(c))
		if err == nil {
			core.Metrics.Reg.Unregister(crawlers.Collector(c))
		}
		return err != nil
	}
	first, a := load()
	second, b := load()
	if a != b {
		t.Error("a second config has policies of its own")
	}
	end(first)
	if !registered(b) {
		t.Error("the counts left the metrics with the first config")
	}
	end(second)
	if registered(b) {
		t.Error("the counts are in the metrics after the last config")
	}
	third, c := load()
	defer end(third)
	if c == a {
		t.Error("the policies outlived the last config")
	}
	if !registered(c) {
		t.Error("the counts of a new start are not in the metrics")
	}
	// Caddy cleans up a module whose config was refused before Build ran too.
	end(new(CrawlersModule))
}

package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/crawlers/internal"
	metrics_config "github.com/deutschland-schild/schild/gateway/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/feature/metrics/metricstest"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
)

// Two configs at the same time, as during a reload, share the policies and the
// counts; when the last one is gone, so are they, and so is their collector.
func TestPoliciesLiveAsLongAsAConfig(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	counters := metricstest.NewMetricsService(metrics_config.MetricsConfig{}, modules.SchildCore{}, metricstest.NewMetricsState())
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func() (end func(), state *internal.CrawlersState) {
		t.Helper()
		c, end := test_config.New(t, core)
		s, err := new(CrawlersServiceFactory).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := test_config.Load(t, s, test_config.Storage(st), counters); err != nil {
			t.Fatal(err)
		}
		return end, s.(*internal.CrawlersService).CrawlersState
	}
	// registered: the counts of c are in the metrics of the gateway.
	registered := func(c *internal.CrawlersState) bool {
		err := counters.Metrics().Reg.Register(internal.NewCrawlersCollector(c))
		if err == nil {
			counters.Metrics().Reg.Unregister(internal.NewCrawlersCollector(c))
		}
		return err != nil
	}
	endFirst, a := load()
	endSecond, b := load()
	if a != b {
		t.Error("a second config has policies of its own")
	}
	endFirst()
	if !registered(b) {
		t.Error("the counts left the metrics with the first config")
	}
	endSecond()
	if registered(b) {
		t.Error("the counts are in the metrics after the last config")
	}
	endThird, c := load()
	defer endThird()
	if c == a {
		t.Error("the policies outlived the last config")
	}
	if !registered(c) {
		t.Error("the counts of a new start are not in the metrics")
	}
}

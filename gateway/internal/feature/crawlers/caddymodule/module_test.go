package caddymodule

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers/impl"
	metrics_config "github.com/deutschland-schild/schild/gateway/internal/feature/metrics/config"
	metricsimpl "github.com/deutschland-schild/schild/gateway/internal/feature/metrics/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Two configs at the same time, as during a reload, share the policies and the
// counts; when the last one is gone, so are they, and so is their collector.
func TestPoliciesLiveAsLongAsAConfig(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	counters := metricsimpl.NewMetricsService(metrics_config.MetricsConfig{}, modules.SchildCore{}, metricsimpl.NewMetricsState())
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	load := func() (end func(), state *impl.CrawlersState) {
		t.Helper()
		c, end := test_config.New(t, core)
		s, err := new(CrawlersServiceFactory).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := test_config.Load(t, s, test_config.Storage(st), counters); err != nil {
			t.Fatal(err)
		}
		return end, s.(*impl.CrawlersService).CrawlersState
	}
	// registered: the counts of c are in the metrics of the gateway.
	registered := func(c *impl.CrawlersState) bool {
		err := counters.Metrics().Reg.Register(impl.NewCrawlersCollector(c))
		if err == nil {
			counters.Metrics().Reg.Unregister(impl.NewCrawlersCollector(c))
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

package impl

import (
	"fmt"
	"testing"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/config"
)

func TestMetricsBoundBytesForWebsitesConfig(t *testing.T) {
	rings := cm.Rings(config.DefaultKeepTenSecondsHours, config.DefaultKeepMinuteHours, config.DefaultKeepTenMinuteDays)

	full32 := monitoring.MetricsBoundBytes(rings, 32)
	full32For := StorageBoundsOf(config.MonitoringConfig{}).MetricsBoundBytes(32)
	if full32 != full32For {
		t.Fatalf("default StorageBoundsOf(...).MetricsBoundBytes = %d, want %d", full32For, full32)
	}

	off1000 := StorageBoundsOf(config.MonitoringConfig{Websites: config.WebsitesConfig{
		MaxTracked: 1024,
		TopLists:   config.TopListsOff,
	}}).MetricsBoundBytes(1000)
	full1000 := StorageBoundsOf(config.MonitoringConfig{Websites: config.WebsitesConfig{
		MaxTracked: 1024,
		TopLists:   config.TopListsFull,
	}}).MetricsBoundBytes(1000)
	if off1000 >= full1000 {
		t.Fatalf("top_lists=off bound (%d) should be smaller than full (%d)", off1000, full1000)
	}

	activeCap64 := StorageBoundsOf(config.MonitoringConfig{Websites: config.WebsitesConfig{
		MaxTracked:        1024,
		TopLists:          config.TopListsFull,
		TopListsActiveCap: 64,
	}}).MetricsBoundBytes(1000)
	if activeCap64 <= off1000 || activeCap64 >= full1000 {
		t.Fatalf("top_lists_active_cap=64 bound (%d) should be between off (%d) and full (%d)", activeCap64, off1000, full1000)
	}

	capped := StorageBoundsOf(config.MonitoringConfig{Websites: config.WebsitesConfig{
		MaxTracked: 1024,
		TopLists:   config.TopListsFull,
		MaxSizeMB:  512,
	}}).MetricsBoundBytes(1000)
	if capped != 512<<20 {
		t.Fatalf("max_size_mb=512 bound = %d, want %d", capped, 512<<20)
	}
}

func TestSiteTopListsActiveCapAndHighMaxTracked(t *testing.T) {
	blocks := make([]websites.Block, 40)
	for i := range blocks {
		blocks[i] = websites.Block{
			Addresses: []string{fmt.Sprintf("site-%02d.example", i)},
			Schild:    true,
			Proxies:   true,
		}
	}
	running := modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeIngress, Blocks: blocks})
	v := newWebsiteSlots(nil, running, 64)
	for _, w := range running.Websites {
		if !v.tracked(w.ID) {
			t.Fatalf("%s is not tracked", w.ID)
		}
	}
	if v.otherSlot != 64 {
		t.Fatalf("otherSlot = %d, want 64", v.otherSlot)
	}

	a := newTrafficAccumulator(true, 2*cm.TopK, len(v.names))
	a.siteTop = true
	a.siteTopK = 4
	a.siteTopActiveCap = 3

	// Record traffic for 5 sites with distinct request counts.
	for i := range 5 {
		s := a.siteSlot(i)
		s.counters[cRequests] = int64((i + 1) * 10)
		s.top.path.add("/index.html", "/index.html", int64((i+1)*10), 0, 0, 0, 0)
	}

	buckets := a.siteBuckets(v, nil)
	if len(buckets) != 5 {
		t.Fatalf("len(buckets) = %d, want 5", len(buckets))
	}
	withTop := 0
	for _, b := range buckets {
		if b.Top != nil {
			withTop++
		}
	}
	if withTop != 3 {
		t.Fatalf("sites with Top = %d, want 3 (top_lists_active_cap)", withTop)
	}
}

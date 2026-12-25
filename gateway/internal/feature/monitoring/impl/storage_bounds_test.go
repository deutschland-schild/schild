package impl

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/config"
)

// The disk budget counts what is on, and nothing of what is off (ADR-0011).
func TestStorageBoundsOf(t *testing.T) {
	bounds := func(monitoringOn, requestsOn bool) (metrics int64, requestsMB int) {
		cfg := config.MonitoringConfig{Enabled: &monitoringOn, Requests: config.RequestsConfig{Enabled: &requestsOn}}
		cfg.SetDefaults()
		b := StorageBoundsOf(cfg)
		if b.MaxTrackedWebsites != config.DefaultMaxTracked {
			t.Errorf("%d websites have numbers of their own", b.MaxTrackedWebsites)
		}
		return b.MetricsBoundBytes(1), b.RequestsMaxSizeMB
	}
	if metrics, mb := bounds(true, true); metrics == 0 || mb != 512 {
		t.Errorf("both on: %d bytes, %d MB", metrics, mb)
	}
	if metrics, mb := bounds(true, false); metrics == 0 || mb != 0 {
		t.Errorf("request ring off: %d bytes, %d MB", metrics, mb)
	}
	if metrics, mb := bounds(false, true); metrics != 0 || mb != 0 {
		t.Errorf("monitoring off: %d bytes, %d MB", metrics, mb)
	}
}

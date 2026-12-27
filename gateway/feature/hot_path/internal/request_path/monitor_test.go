package request_path

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/config"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/behaviourtest"
	behaviourconfig "github.com/deutschland-schild/schild/gateway/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/monitoringtest"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// liveCounters closes the current second and returns its counters.
func liveCounters(t *testing.T, m *monitoringtest.Monitor) cm.TrafficCounters {
	t.Helper()
	ch, _, cancel, ok := m.Subscribe(0)
	if !ok {
		t.Fatal("subscribe")
	}
	defer cancel()
	m.Tick(time.Now().Truncate(time.Second).Add(time.Second))
	select {
	case b := <-ch:
		var tick cm.LiveTick
		if err := json.Unmarshal(b, &tick); err != nil {
			t.Fatal(err)
		}
		return tick.Traffic
	case <-time.After(time.Second):
		t.Fatal("no tick")
	}
	return cm.TrafficCounters{}
}

// Observe-mode rate limits reach the monitor as would_rate_limit (FEAT-11
// measurement finding 2: the counter stayed 0).
func TestMonitorCountsObservedRateLimits(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	b := behaviourconfig.BehaviourConfig{PresetLimitsMode: config.BehaviourOff}
	for _, id := range config.ScenarioIDs {
		b.Scenarios.Get(id).Mode = config.BehaviourDetect
	}
	b.RateLimits = []behaviourconfig.RateLimitConfig{{ID: "search", Route: "/search", Limit: 2, Window: caddy.Duration(time.Minute), Burst: 2, Mode: config.BehaviourDetect}}
	useBehaviour(e.g, behaviourtest.NewEmptyEngine(behaviourtest.EngineConfig{Behaviour: b, InstalledAt: time.Now().Add(-60 * 24 * time.Hour)}))
	m, err := monitoringtest.NewMonitor(monitoringtest.MonitorConfig{StoragePath: t.TempDir(), Log: quiet}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	alsoUse(e.g, Modules{Finished: []hot_path.FinishedStage{m}})
	for i := 0; i < 10; i++ {
		if r := e.do(t, "GET", "/search", "", "", nil); r.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, r.StatusCode)
		}
	}
	c := liveCounters(t, m)
	if c.Requests != 10 || c.Forwarded != 10 || c.WouldRateLimit != 8 || c.RateLimited != 0 {
		t.Fatalf("counters: %+v", c)
	}
}

// A request whose handler panicked never reaches record: it counts all the same.
func TestMonitorCountsPanics(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	e.g.RecordPanic(r, "") // monitoring off
	m, err := monitoringtest.NewMonitor(monitoringtest.MonitorConfig{StoragePath: t.TempDir(), Log: quiet}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	alsoUse(e.g, Modules{Finished: []hot_path.FinishedStage{m}})
	e.g.RecordPanic(r, "")
	if c := liveCounters(t, m); c.Requests != 1 || c.FailClosedBy.Panic != 1 {
		t.Fatalf("counters: %+v", c)
	}
}

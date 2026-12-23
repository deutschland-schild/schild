package gate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	behaviourconfig "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// liveCounters closes the current second and returns its counters.
func liveCounters(t *testing.T, m *impl.Monitor) cm.TrafficCounters {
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
	b := behaviourconfig.BehaviourConfig{PresetLimits: config.BehaviourOff}
	for _, id := range config.ScenarioIDs {
		b.Scenarios.Get(id).Mode = config.BehaviourObserve
	}
	b.RateLimits = []config.RateLimit{{ID: "search", Route: "/search", Limit: 2, Per: "1m", Burst: 2, Mode: config.BehaviourObserve}}
	useBehaviour(e.g, behaviour_engine.NewEmptyEngine(behaviour_engine.Config{Behaviour: b, InstalledAt: time.Now().Add(-60 * 24 * time.Hour)}))
	m, err := impl.NewMonitor(impl.MonitorConfig{StoragePath: t.TempDir(), Log: quiet}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	alsoUse(e.g, Modules{Monitoring: m})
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
	e.g.RecordPanic(r) // monitoring off
	m, err := impl.NewMonitor(impl.MonitorConfig{StoragePath: t.TempDir(), Log: quiet}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	alsoUse(e.g, Modules{Monitoring: m})
	e.g.RecordPanic(r)
	if c := liveCounters(t, m); c.Requests != 1 || c.FailClosedBy.Panic != 1 {
		t.Fatalf("counters: %+v", c)
	}
}

// Every rule id of a detection is counted, not only the first eight (FEAT-11
// measurement finding 3a).
func TestRuleIDsNotCut(t *testing.T) {
	var ms []waf.Match
	for i := 0; i < 23; i++ {
		ms = append(ms, waf.Match{ID: 941100 + i})
	}
	ms = append(ms, waf.Match{ID: 941100}, waf.Match{ID: 1000007})
	ids := ruleIDs(ms)
	if len(ids) != 24 {
		t.Fatalf("got %d ids: %v", len(ids), ids)
	}
	if ids[0] != "941100" || ids[22] != fmt.Sprint(941122) || ids[23] != "1000007" {
		t.Fatalf("ids: %v", ids)
	}
	if ruleIDs(nil) != nil {
		t.Fatal("no matches, no ids")
	}
}

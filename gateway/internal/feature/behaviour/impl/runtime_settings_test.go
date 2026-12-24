package impl

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func form(limit int) contractconfig.RateLimit {
	return contractconfig.RateLimit{ID: "form", Route: "/form", Limit: limit, Burst: limit, Per: "1m", Mode: "block"}
}

func newService(t *testing.T, core testCore, s *BehaviourState, cfg config.BehaviourConfig) *BehaviourService {
	t.Helper()
	m := NewBehaviourService(cfg, core.SchildCore, s)
	if err := test_config.Load(t, m, test_config.Storage(core.Store)); err != nil {
		t.Fatal(err)
	}
	m.UseSettings(t.Context(), modules.Settings{Site: core.Config()})
	return m
}

// A config that the changes do not fit is refused at a reload. A change made between the
// check and the end of a reload counts for the config that runs afterwards.
func TestChangesDuringAReload(t *testing.T) {
	core := newCore(t)
	state := NewBehaviourState(core.SchildCore)
	old := newService(t, core, state, defaultSettings())
	if err := old.SetDashboardLimits(t.Context(), []contractconfig.RateLimit{form(5)}); err != nil {
		t.Fatal(err)
	}
	same := defaultSettings()
	same.RateLimits = []contractconfig.RateLimit{form(9)}
	if err := test_config.Load(t, NewBehaviourService(same, core.SchildCore, state), test_config.Storage(core.Store)); err == nil || !strings.Contains(err.Error(), `duplicate rate limit id "form"`) {
		t.Errorf("a config with a rate limit the dashboard has too: %v", err)
	}

	next := NewBehaviourService(defaultSettings(), core.SchildCore, state)
	if err := test_config.Load(t, next, test_config.Storage(core.Store)); err != nil {
		t.Fatal(err)
	}
	change := func(m *BehaviourService, scenario string) {
		t.Helper()
		if err := m.ChangeScenarios(t.Context(), map[string]string{scenario: "off"}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	change(old, contractconfig.ScenarioPathProbing)
	if err := next.CheckChangedSettings(); err != nil {
		t.Fatal(err)
	}
	next.UseSettings(t.Context(), modules.Settings{Site: core.Config()})
	change(old, contractconfig.ScenarioWAFRepeat) // a call still on its way in the old config
	for _, scenario := range []string{contractconfig.ScenarioPathProbing, contractconfig.ScenarioWAFRepeat} {
		if in := next.Settings().Scenarios; in.Get(scenario).Mode != "off" || next.Engine.Mode(scenario) != "off" {
			t.Errorf("%s is not off in the config that runs", scenario)
		}
	}
	if l := next.Settings().RateLimits; len(l) != 1 || l[0].ID != "form" {
		t.Errorf("rate limits: %+v", l)
	}
}

// A refused change leaves the settings and schild.db as they are.
func TestRefusedChange(t *testing.T) {
	core := newCore(t)
	m := newService(t, core, NewBehaviourState(core.SchildCore), defaultSettings())
	for _, err := range []error{
		m.ChangeScenarios(t.Context(), map[string]string{"port_scan": "off"}, nil, nil),
		m.ChangeScenarios(t.Context(), map[string]string{contractconfig.ScenarioPathProbing: "ban"}, nil, nil),
		m.ChangeDetectors(t.Context(), nil, map[string]contractconfig.DetectorThresholds{contractconfig.DetectorRouteWave: {Count: 1}}),
		m.SetDashboardLimits(t.Context(), []contractconfig.RateLimit{form(0)}),
	} {
		if err == nil {
			t.Error("not refused")
		}
	}
	if got := m.Settings().Scenarios.PathProbing.Mode; got != contractconfig.ScenarioRecommended[contractconfig.ScenarioPathProbing] || len(m.DashboardLimits()) != 0 {
		t.Errorf("a refused change is in force: %s %v", got, m.DashboardLimits())
	}
	for _, key := range []string{runtimeConfigKey, rateLimitsKey} {
		if raw, err := core.Store.Get(t.Context(), key); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: %s %v", key, raw, err)
		}
	}
}

// What the group has is stored only when it fits, and never over a change made here since.
func TestSettingsOfTheGroup(t *testing.T) {
	core := newCore(t)
	m := newService(t, core, NewBehaviourState(core.SchildCore), defaultSettings())
	take := map[string]func(ctx context.Context, old, value []byte) error{}
	for _, v := range m.SharedValues() {
		take[v.Key] = v.Take
	}
	if err := take[runtimeConfigKey](t.Context(), nil, []byte(`{"scenarios":{"path_probing":{"mode":"ban"}}}`)); err == nil || !strings.Contains(err.Error(), "config drift") {
		t.Errorf("a mode this version does not know: %v", err)
	}
	limits, _ := json.Marshal([]contractconfig.RateLimit{form(5)})
	if err := take[rateLimitsKey](t.Context(), nil, limits); err != nil {
		t.Fatal(err)
	}
	if err := take[runtimeConfigKey](t.Context(), nil, []byte(`{"scenarios":{"path_probing":{"mode":"off"}}}`)); err != nil {
		t.Fatal(err)
	}
	if m.Engine.Mode(contractconfig.ScenarioPathProbing) != "off" || len(m.DashboardLimits()) != 1 {
		t.Error("the settings of the group are not in force")
	}
	if err := take[runtimeConfigKey](t.Context(), []byte(`{}`), []byte(`{}`)); !errors.Is(err, store.ErrChanged) {
		t.Errorf("over a value that changed since: %v", err)
	}
	if m.Engine.Mode(contractconfig.ScenarioPathProbing) != "off" {
		t.Error("a value that was not stored is in force")
	}
}

// Stored changes that do not fit the config are left out at the start, each part on its own,
// until somebody saves them again.
func TestDroppedSettings(t *testing.T) {
	core := newCore(t)
	put := func(key, value string) {
		t.Helper()
		if err := core.Store.Put(t.Context(), key, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	limits, _ := json.Marshal([]contractconfig.RateLimit{form(5)})
	put(rateLimitsKey, string(limits))
	put(runtimeConfigKey, `{"scenarios":{"path_probing":{"mode":"ban"}}}`)
	if n := droppedSettings(t.Context(), core.Store, defaultSettings()); len(n) != 1 || !strings.Contains(n[0], "NOT applied") || !strings.Contains(n[0], "path_probing") {
		t.Errorf("said before the start: %q", n)
	}
	m := newService(t, core, NewBehaviourState(core.SchildCore), defaultSettings())
	if !m.SettingsDropped() || len(m.DashboardLimits()) != 1 || m.Settings().Scenarios.PathProbing.Mode != contractconfig.ScenarioRecommended[contractconfig.ScenarioPathProbing] {
		t.Errorf("dropped %v, limits %v, settings %+v", m.SettingsDropped(), m.DashboardLimits(), m.Settings())
	}
	if err := m.ChangeScenarios(t.Context(), map[string]string{contractconfig.ScenarioPathProbing: "off"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if m.SettingsDropped() || len(droppedSettings(t.Context(), core.Store, defaultSettings())) != 0 {
		t.Error("still reported after the settings were saved again")
	}

	// What an older version stored and nobody can read stays where it is.
	core = newCore(t)
	put = func(key, value string) { _ = core.Store.Put(t.Context(), key, []byte(value)) }
	put(overlayKey, `{"behaviour":{"scenarios":{"port_scan":{"mode":"off"}}}}`)
	if m := newService(t, core, NewBehaviourState(core.SchildCore), defaultSettings()); !m.SettingsDropped() {
		t.Error("an old value that does not fit is not reported")
	}
	if _, err := core.Store.Get(t.Context(), runtimeConfigKey); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an old value that does not fit was taken over: %v", err)
	}
}

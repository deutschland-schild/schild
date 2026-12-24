//go:build !release

package caddyplugin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

func init() {
	caddy.RegisterModule(stepsRecorderFactory{ID: "schild.test_steps_a"})
	caddy.RegisterModule(stepsRecorderFactory{ID: "schild.test_steps_z"})
}

// stepsRecorderFactory builds a module that writes down its steps. The build of this test
// has two of them, the first and the last in the order of their IDs.
type stepsRecorderFactory struct {
	ID string `json:"-"`
	// RefuseLoad has Load return errRefusedByLoad.
	RefuseLoad bool `json:"refuse_load,omitempty"`
}

type stepsRecorder struct{ stepsRecorderFactory }

var (
	errRefusedByLoad = errors.New("what is stored cannot be read")
	// recordedSteps are the steps of both, in their order. Caddy loads one config at a time.
	recordedSteps []string
)

func (m stepsRecorderFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: caddy.ModuleID(m.ID), New: func() caddy.Module { return &stepsRecorderFactory{ID: m.ID} }}
}

func (m *stepsRecorderFactory) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	m.record("build")
	return &stepsRecorder{*m}, nil
}

func (m *stepsRecorderFactory) record(step string) {
	recordedSteps = append(recordedSteps, step+" "+strings.TrimPrefix(m.ID, "schild.test_steps_"))
}

func (s *stepsRecorder) Connect(modules.BuiltModules) error {
	s.record("connect")
	return nil
}

func (s *stepsRecorder) Load(context.Context) error {
	s.record("load")
	if s.RefuseLoad {
		return errRefusedByLoad
	}
	return nil
}

func (*stepsRecorder) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (*stepsRecorder) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (s *stepsRecorder) Start()                     { s.record("start") }
func (s *stepsRecorder) Stop()                      { s.record("stop") }

// loadRecordingSteps loads the site, and returns the steps the two modules took until then.
func loadRecordingSteps(t *testing.T, s *testSite, refuse bool) ([]string, error) {
	t.Helper()
	settings := modulesOfTest(t, s.cfgPath)
	settings["test_steps_z"] = map[string]any{"refuse_load": refuse}
	cfg := siteConfig(t, s.cfgPath, map[string]any{"schild": map[string]any{"config_file": s.cfgPath, "modules": settings}})
	recordedSteps = nil
	err := caddy.Load(withDashboard(t, cfg, s.cfgPath), true)
	return slices.Clone(recordedSteps), err
}

func wantRefusedByLoad(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "module schild.test_steps_z: "+errRefusedByLoad.Error()) {
		t.Fatalf("%v, want the error of Load with the name of the module", err)
	}
}

func wantSteps(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("steps %q\nwant  %q", got, want)
	}
}

// A start ends with the error of Load, and no module has started.
func TestLoadRefusesAStart(t *testing.T) {
	s := writeSite(t, "")
	t.Cleanup(func() { _ = caddy.Stop() })
	steps, err := loadRecordingSteps(t, s, true)
	wantRefusedByLoad(t, err)
	wantSteps(t, steps, "build a", "build z", "connect a", "connect z", "load a", "load z")
	if running(s.dataDir()) != nil {
		t.Error("a gateway runs after a start that was refused")
	}
}

// Every module takes a step before any takes the next one, at a start and at a reload. A
// reload that Load refuses leaves the config before and its modules in force.
func TestLoadRefusesAReload(t *testing.T) {
	s := writeSite(t, "")
	t.Cleanup(func() { _ = caddy.Stop() })
	steps, err := loadRecordingSteps(t, s, false)
	if err != nil {
		t.Fatal(err)
	}
	untilStart := []string{"build a", "build z", "connect a", "connect z", "load a", "load z", "start a", "start z"}
	wantSteps(t, steps, untilStart...)
	gateway := running(s.dataDir())
	if gateway == nil {
		t.Fatal("no gateway runs")
	}
	before := gateway.RunningModules()

	steps, err = loadRecordingSteps(t, s, true)
	wantRefusedByLoad(t, err)
	wantSteps(t, steps, "build a", "build z", "connect a", "connect z", "load a", "load z")
	if running(s.dataDir()) != gateway || stopped(gateway) {
		t.Fatal("the refused reload ended the gateway")
	}
	if !slices.Equal(gateway.RunningModules(), before) {
		t.Error("the refused reload replaced modules")
	}
	if status := dashboardStatus(t, s.dash); status != http.StatusOK {
		t.Errorf("the dashboard answers %d after the refused reload", status)
	}

	// The next reload does not suffer from the refused one.
	steps, err = loadRecordingSteps(t, s, false)
	if err != nil {
		t.Fatal(err)
	}
	wantSteps(t, steps, append(untilStart, "stop a", "stop z")...)
	if running(s.dataDir()) != gateway {
		t.Error("the reload replaced the gateway")
	}
}

var (
	_ modules.SchildServiceFactory = (*stepsRecorderFactory)(nil)
	_ modules.ConnectsToOthers     = (*stepsRecorder)(nil)
	_ modules.LoadsStoredState     = (*stepsRecorder)(nil)
)

package impl

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/registry"
)

// TestStopWithoutStart: a config whose load failed never started its module.
// Its Stop does not end the updates of the config that runs.
func TestStopWithoutStart(t *testing.T) {
	ended := false
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rules, err := registry.NewRuleRegistry(t.Context(), registry.RuleRegistryOptions{Store: st, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	f := &WAFState{RuleRegistry: rules, core: modules.SchildCore{Log: slog.New(slog.DiscardHandler)}, runningConfigs: 1, stopHubUpdates: func() { ended = true }}
	refused := &WAFService{WAFState: f}
	refused.Stop()
	if f.runningConfigs != 1 || ended {
		t.Fatalf("%d configs run, updates ended: %v", f.runningConfigs, ended)
	}
	(&WAFService{WAFState: f}).Start()
	if f.runningConfigs != 2 {
		t.Fatalf("%d configs run, want 2", f.runningConfigs)
	}
}

// TestCrashOfTheHubUpdate: a panic is logged and reported, so that the loop
// starts again.
func TestCrashOfTheHubUpdate(t *testing.T) {
	var log strings.Builder
	f := &WAFState{core: modules.SchildCore{Log: slog.New(slog.NewTextHandler(&log, nil))}} // no registry: Run panics
	if !f.updateHubRules(context.Background()) {
		t.Error("the panic is not reported")
	}
	if !strings.Contains(log.String(), "background loop crashed") || !strings.Contains(log.String(), "loop=crowdsec") {
		t.Errorf("log: %s", log.String())
	}
}

package impl

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// TestStopWithoutStart: a config whose load failed never started its module.
// Its Stop does not end the updates of the config that runs.
func TestStopWithoutStart(t *testing.T) {
	ended := false
	f := &WAFState{runningConfigs: 1, stopHubUpdates: func() { ended = true }}
	refused := NewWAFService(f)
	refused.Stop()
	if f.runningConfigs != 1 || ended {
		t.Fatalf("%d configs run, updates ended: %v", f.runningConfigs, ended)
	}
	NewWAFService(f).Start()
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

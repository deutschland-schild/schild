package impl

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/registry"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// TestStopWithoutStart: a config whose load failed never started its module.
// Its Stop does not end the updates of the config that runs.
func TestStopWithoutStart(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rules, err := registry.NewRuleRegistry(t.Context(), registry.RuleRegistryOptions{Store: st, Audit: audit_log.NoAuditLog(st), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	f := &WAFState{RuleRegistry: rules, core: modules.SchildCore{Log: slog.New(slog.DiscardHandler)}, runningConfigs: 1}
	f.hubUpdates.Start(t.Context(), "crowdsec", func(ctx context.Context) { <-ctx.Done() })
	t.Cleanup(f.hubUpdates.Stop)
	refused := &WAFService{WAFState: f}
	refused.Stop()
	if f.runningConfigs != 1 || len(f.hubUpdates.Running()) != 1 {
		t.Fatalf("%d configs run, updates: %v", f.runningConfigs, f.hubUpdates.Running())
	}
	(&WAFService{WAFState: f}).Start()
	if f.runningConfigs != 2 {
		t.Fatalf("%d configs run, want 2", f.runningConfigs)
	}
}

// TestCrashOfTheHubUpdate: a panic is logged and does not end the updates.
func TestCrashOfTheHubUpdate(t *testing.T) {
	log := new(lockedLog)
	f := &WAFState{hubUpdates: background_loops.BackgroundLoops{Log: slog.New(slog.NewTextHandler(log, nil))}} // no registry: Run panics
	f.addRunningConfig()
	defer f.removeRunningConfig()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(log.text(), "background loop crashed"); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the panic is not logged")
		}
	}
	if !strings.Contains(log.text(), "loop=crowdsec") {
		t.Errorf("log: %s", log.text())
	}
	if running := f.hubUpdates.Running(); len(running) != 1 {
		t.Errorf("the updates ended with the panic: %v", running)
	}
}

// lockedLog is written by the loop while the test reads it.
type lockedLog struct {
	lock    sync.Mutex
	written strings.Builder
}

func (l *lockedLog) Write(b []byte) (int, error) {
	l.lock.Lock()
	defer l.lock.Unlock()
	return l.written.Write(b)
}

func (l *lockedLog) text() string {
	l.lock.Lock()
	defer l.lock.Unlock()
	return l.written.String()
}

//go:build !release

package core_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// configRecorder is a module that notes the config and cannot store it.
type configRecorder struct{ applied []modules.AppliedConfig }

func (m *configRecorder) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return m, nil
}

func (m *configRecorder) RecordAppliedConfig(_ context.Context, applied modules.AppliedConfig) error {
	m.applied = append(m.applied, applied)
	return errors.New("the disk is full")
}

func (*configRecorder) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (*configRecorder) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (*configRecorder) Start()                       {}
func (*configRecorder) Stop()                        {}

// The audit log is not required (RFC-0174): a gateway without it starts and takes changes. The
// config that runs is told to any module that notes it, and an error of that one stops nothing.
func TestAGatewayWithoutTheAuditLogTakesChanges(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	recorder := new(configRecorder)
	build := apptest.NeededModules(t)
	delete(build.Factories, "schild.audit_log")
	build.Factories["schild.test_recorder"] = recorder
	gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: filepath.Join(h.Dir, "schild.yaml"), Modules: build, NoListeners: true})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	if len(recorder.applied) != 1 || recorder.applied[0].Source != modules.FromSchildYAML || !strings.Contains(string(recorder.applied[0].Content), `"listen"`) {
		t.Errorf("told %+v, want schild.yaml once", recorder.applied)
	}
	days := 5
	ctx := audit_log.WithOrigin(t.Context(), audit_log.Origin{Operation: "dashboard:updateSettings", Actor: audit_log.Dashboard("admin", "0a1b2c3d")})
	err = apptest.ModuleOf[storage.Storage](gw).ChangeRetention(ctx, retention.RetentionRuntimeConfig{RawIPDays: &days})
	if err != nil || gw.Config().Retention.RawIPDays != days {
		t.Fatalf("a change without an audit log: %v", err)
	}
	if n, _, err := outbox.CountWaiting(t.Context(), apptest.DatabaseOf(gw)); err != nil || n != 0 {
		t.Errorf("%d entries wait for a log that is not there (%v)", n, err)
	}
}

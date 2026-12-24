//go:build !release

package test

import (
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// TestAuditStatusHandedToMonitor: the running gateway reads the state of
// its audit log at start and hands it to the monitor, which makes the hints
// audit_stuck and audit_size from it. A new log is neither stuck nor large.
func TestAuditStatusHandedToMonitor(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	if apptest.NumbersOf(h.Gateway) == nil {
		t.Skip("monitoring is off in this harness")
	}
	deadline := time.Now().Add(5 * time.Second)
	for apptest.MonitorOf(h.Gateway).AuditStatus() == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	s := apptest.MonitorOf(h.Gateway).AuditStatus()
	if s == nil {
		t.Fatal("no state of the audit log after the start")
	}
	if s.Stuck || s.Large || s.SizeBytes <= 0 || s.SizeHintBytes != audit_log.SizeHintBytes {
		t.Errorf("%+v", *s)
	}
	for _, hint := range apptest.NumbersOf(h.Gateway).ServerHints(time.Now()) {
		if hint.Code == "audit_stuck" || hint.Code == "audit_size" {
			t.Errorf("hint of a new log: %+v", hint)
		}
	}
}

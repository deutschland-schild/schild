//go:build !release

package group_of_gateways

import (
	"context"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// AuditEntry is a change as a handler of the dashboard writes it.
func AuditEntry(subject string, at time.Time) audit_log.AuditEntry {
	return audit_log.AuditEntry{Action: "allowlist.add", Operation: "dashboard:addAllowlistEntry", Actor: audit_log.Dashboard("admin", "0a1b2c3d"),
		Subject: subject, After: map[string]any{"ip": "203.0.113.7", "level": "no_block"}, Time: at}
}

func (g *GroupNode) WriteAudit(t *testing.T, subject string, at time.Time) {
	t.Helper()
	if err := apptest.AuditLogOf(g.H.Gateway).Write(context.Background(), AuditEntry(subject, at)); err != nil {
		t.Fatal(err)
	}
}

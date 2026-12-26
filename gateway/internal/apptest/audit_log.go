//go:build !release

package apptest

import (
	"github.com/deutschland-schild/schild/gateway/feature/audit_log/audittest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// AuditLogOf is the audit log of gw with what only tests ask it, nil in a build without one.
func AuditLogOf(gw *core.Gateway) *audittest.AuditLogService {
	for _, m := range gw.RunningModules() {
		if log, ok := m.(*audittest.AuditLogService); ok {
			return log
		}
	}
	return nil
}

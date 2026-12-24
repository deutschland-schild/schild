//go:build !release

package apptest

import (
	"github.com/deutschland-schild/schild/gateway/internal/core"
	audit_log_impl "github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/impl"
)

// AuditLogOf is the audit log of gw with what only tests ask it, nil in a build without one.
func AuditLogOf(gw *core.Gateway) *audit_log_impl.AuditLogService {
	for _, m := range gw.RunningModules() {
		if log, ok := m.(*audit_log_impl.AuditLogService); ok {
			return log
		}
	}
	return nil
}

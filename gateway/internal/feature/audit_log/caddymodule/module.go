// Package caddymodule registers the audit log with Caddy, as schild.audit_log, and its command
// `schild audit`.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/impl"
)

func init() {
	caddy.RegisterModule(new(AuditLogServiceFactory))
	command_line.Register(impl.AuditCommand)
}

var auditLogStates = state_pool.New[*impl.AuditLogState]()

// AuditLogServiceFactory is the Caddy module schild.audit_log. Caddy makes one for every
// config and fills in its settings, and Build makes the AuditLogService that runs.
type AuditLogServiceFactory struct {
	config.AuditLogConfig
}

// CaddyModule gives the module its name in the config, schild.audit_log.
func (*AuditLogServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.audit_log", New: func() caddy.Module { return new(AuditLogServiceFactory) }}
}

func (m *AuditLogServiceFactory) Validate() error { return m.Check() }

// StartOnlyChanges: the copy is opened once.
func (m *AuditLogServiceFactory) StartOnlyChanges(running modules.SchildServiceFactory) []string {
	if before, ok := running.(*AuditLogServiceFactory); ok && before.Stream != m.Stream {
		return []string{"audit_log.stream"}
	}
	return nil
}

// Build takes over the log of the config before.
func (m *AuditLogServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := auditLogStates.Take(c, func() *impl.AuditLogState { return impl.NewAuditLogState(m.AuditLogConfig, c) })
	return impl.NewAuditLogService(m.AuditLogConfig, state, c.DataDir), nil
}

var (
	_ modules.SchildServiceFactory = (*AuditLogServiceFactory)(nil)
	_ modules.HasStartOnlySettings = (*AuditLogServiceFactory)(nil)
	_ caddy.Validator              = (*AuditLogServiceFactory)(nil)
)

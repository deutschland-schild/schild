// Package caddymodule registers the audit log with Caddy, as schild.audit_log, and its command
// `schild audit`.
package caddymodule

import (
	"context"
	"slices"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/command_line"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log/config"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log/internal"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log/internal/audit_log_tables"
	"github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"
)

func init() {
	caddy.RegisterModule(new(AuditLogServiceFactory))
	command_line.Register(internal.AuditCommand)
	table_definitions.Register(audit_log_tables.Tables())
}

var auditLogStates = state_pool.New[*internal.AuditLogState]()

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
	if before, ok := running.(*AuditLogServiceFactory); ok && !slices.Equal(before.Output, m.Output) {
		return []string{"audit_log.output"}
	}
	return nil
}

// Build takes over the log of the config before.
func (m *AuditLogServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := auditLogStates.Take(c, func() *internal.AuditLogState { return internal.NewAuditLogState(m.AuditLogConfig, c) })
	return internal.NewAuditLogService(m.AuditLogConfig, state, c.DataDir), nil
}

var (
	_ modules.SchildServiceFactory = (*AuditLogServiceFactory)(nil)
	_ modules.HasStartOnlySettings = (*AuditLogServiceFactory)(nil)
	_ caddy.Validator              = (*AuditLogServiceFactory)(nil)
)

// Package caddymodule registers the audit log with Caddy, as schild.audit_log, and its command
// `schild audit`.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/impl"
)

func init() {
	caddy.RegisterModule(new(AuditLogServiceFactory))
	command_line.Register(impl.AuditCommand)
}

var auditLogStates = state_pool.New[*impl.AuditLogState]()

// AuditLogServiceFactory is the Caddy module schild.audit_log. Caddy makes one for every
// config, and Build makes the AuditLogService that runs. Its settings are still those under
// audit in schild.yaml.
type AuditLogServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.audit_log.
func (*AuditLogServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.audit_log", New: func() caddy.Module { return new(AuditLogServiceFactory) }}
}

// Build takes over the log of the config before.
func (*AuditLogServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	state := auditLogStates.Take(c, func() *impl.AuditLogState { return impl.NewAuditLogState(c) })
	return impl.NewAuditLogService(state, c.DataDir), nil
}

var _ modules.SchildServiceFactory = (*AuditLogServiceFactory)(nil)

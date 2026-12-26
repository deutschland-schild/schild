//go:build !release

package audittest

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/feature/audit_log/internal"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// AuditLogService is the service of the module.
type AuditLogService = internal.AuditLogService

// OpenAuditLog opens the audit log as a command next to a running gateway does.
func OpenAuditLog(ctx context.Context, database *store.Store, path, node string) (*internal.Log, error) {
	return internal.OpenRead(ctx, database, path, node)
}

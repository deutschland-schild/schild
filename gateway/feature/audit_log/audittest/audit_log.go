//go:build !release

package audittest

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/audit_log/internal"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log/internal/outbox_rows"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// AuditLogService is the service of the module.
type AuditLogService = internal.AuditLogService

// OpenAuditLog opens the audit log as a command next to a running gateway does.
func OpenAuditLog(ctx context.Context, database *store.Store, path, node string) (*internal.Log, error) {
	return internal.OpenRead(ctx, database, path, node)
}

// WaitingEntry is an entry that is not in audit.db yet.
type WaitingEntry = outbox_rows.WaitingEntry

// Waiting returns the entries that wait for audit.db, oldest first.
func Waiting(ctx context.Context, database *store.Store) ([]WaitingEntry, error) {
	return outbox_rows.Waiting(ctx, database, 100000)
}

// PutWaiting has an entry of a change wait. body gets the id it is written with.
func PutWaiting(ctx context.Context, database *store.Store, at time.Time, body func(id string) []byte) error {
	id, err := outbox_rows.NextID(ctx, database, "k")
	if err != nil {
		return err
	}
	return outbox_rows.Put(ctx, database, WaitingEntry{ID: id, TimeMS: at.UnixMilli(), Class: "change", Body: body(id)})
}

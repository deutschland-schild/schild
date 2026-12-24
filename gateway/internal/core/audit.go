package core

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// putAudited writes a value the gateway keeps under a key and the entries of
// the change in one transaction of schild.db (contracts/audit.md section
// 4). entries builds them from the origin of the change, which the handler
// of the call put into ctx. A change without an origin (a member of the
// group handed it over, the start read it) writes the value alone. The
// caller may hold its own lock: the transaction is around this write only.
func (gw *Gateway) putAudited(ctx context.Context, key string, raw []byte, entries func(o audit_log.Origin) []audit_log.AuditEntry) error {
	return gw.writeAudited(ctx, entries, func(ctx context.Context) error { return gw.Store.Put(ctx, key, raw) })
}

// writeAudited is putAudited for any write of the store.
func (gw *Gateway) writeAudited(ctx context.Context, entries func(o audit_log.Origin) []audit_log.AuditEntry, write func(ctx context.Context) error) error {
	return gw.Audit.Change(ctx, entries, write)
}

// one is the entries of a change with a single entry.
func one(action, subject, website string, before, after any) func(o audit_log.Origin) []audit_log.AuditEntry {
	return audit_log.One(action, subject, website, before, after)
}

func asMap(v any) map[string]any { return audit_log.AsMap(v) }

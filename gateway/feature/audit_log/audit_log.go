package audit_log

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// RecordsChanges writes the entries of a change, in one transaction with it. In the running
// gateway this is the AuditLog, in a command on the host the package outbox.
type RecordsChanges interface {
	// Tx runs a change and writes its entries in one transaction of schild.db: f makes the
	// change with the context it gets and notes its entries. An error of f, or an entry that
	// cannot be written, rolls the change back. Inside f only the store is called.
	Tx(ctx context.Context, f func(ctx context.Context, rec *Rec) error) error
	// Change is Tx for a change whose entries are known before. entries builds them from the
	// origin in ctx (WithOrigin). Without an origin, or with nil entries, write runs alone.
	Change(ctx context.Context, entries func(o Origin) []AuditEntry, write func(ctx context.Context) error) error
	// Write writes the entries of a change that is not in schild.db. Called before the answer.
	Write(ctx context.Context, entries ...AuditEntry) error
	// OnChange returns a context for code that changes a value of the store somewhere below:
	// f gets the value before and after, and the entries it notes go into that transaction.
	OnChange(ctx context.Context, f func(c store.Change, rec *Rec) error) context.Context
}

// AuditLog says who changed what on this gateway, and in a group on the others. A module finds
// it in Connect, and works without it in a build that has none: NoAuditLog.
type AuditLog interface {
	RecordsChanges

	// Once writes entries one time for each key, also over a restart: for what the gateway finds
	// again and again, such as a token that has ended. entries is called when the key is new.
	Once(ctx context.Context, key string, entries func(ctx context.Context) ([]AuditEntry, error)) error
	// Refused counts a call that was refused. It never waits for the database.
	Refused(call RefusedCall)
	// BudgetLeft reports whether a token of the agent API may write another entry, and after
	// how many seconds when not.
	BudgetLeft(tokenID string) (ok bool, retryAfter int)

	// List returns entries, newest first, and the cursor of the next page, "" when there is
	// none. A cursor of nobody is ErrCursor.
	List(ctx context.Context, f Filter, cursor string, limit int) (entries []map[string]any, next string, err error)
	// View is List for a viewer that does not see everything (contract/audit View). A page may
	// hold fewer than limit.
	View(ctx context.Context, f Filter, viewer, website, cursor string, limit int) (entries []map[string]any, next string, err error)
	// Naming returns the entries that name an address, newest first. It reads every entry: for
	// the export of what is stored about an address, and for nothing that runs often.
	Naming(ctx context.Context, address string, limit int) ([]map[string]any, error)

	// Status is the state of the log for the hints of the dashboard.
	Status(ctx context.Context) Status
	// Retain deletes what is past audit_log.keep_days and returns how many entries that were.
	Retain(ctx context.Context) (int64, error)
}

// SharedEntries are the entries for the other gateways of a group (contracts/audit.md
// section 9), also those of gateways that are gone. A place is a number in the order this
// gateway stored them.
type SharedEntries interface {
	// Epoch names the file the places count in. A gateway with another one starts at 0.
	Epoch(ctx context.Context) (string, error)
	// After returns at most AskBatch entries after a place, and the place of the last one.
	After(ctx context.Context, after int64) (rows []json.RawMessage, next int64, err error)
	// Head is the place of the newest entry, 0 without one.
	Head(ctx context.Context) (int64, error)
	// OwnSince reports whether this gateway wrote an entry itself after the place.
	OwnSince(ctx context.Context, after int64) (bool, error)
	// Import stores entries of another gateway and returns how many were new. Each is checked,
	// and none is stored twice.
	Import(ctx context.Context, rows []json.RawMessage) (int, error)
}

// NoAuditLog is the audit log of a build without this module: a change is made and nobody
// writes it down. It is still one transaction of schild.db, so a change that is refused halfway
// leaves nothing behind. That is why it needs the database.
func NoAuditLog(database *store.Store) AuditLog { return noAuditLog{database: database} }

type noAuditLog struct {
	database *store.Store
}

func (n noAuditLog) Tx(ctx context.Context, f func(ctx context.Context, rec *Rec) error) error {
	return n.database.InTx(ctx, func(ctx context.Context) error { return f(ctx, new(Rec)) })
}

func (n noAuditLog) Change(ctx context.Context, entries func(o Origin) []AuditEntry, write func(ctx context.Context) error) error {
	if _, ok := OriginOf(ctx); !ok || entries == nil {
		return write(ctx)
	}
	return n.database.InTx(ctx, write)
}

func (noAuditLog) Write(context.Context, ...AuditEntry) error { return nil }

func (noAuditLog) OnChange(ctx context.Context, _ func(c store.Change, rec *Rec) error) context.Context {
	return ctx
}

func (noAuditLog) Once(context.Context, string, func(ctx context.Context) ([]AuditEntry, error)) error {
	return nil
}

func (noAuditLog) Refused(RefusedCall) {}

func (noAuditLog) BudgetLeft(string) (ok bool, retryAfter int) { return true, 0 }

func (noAuditLog) List(context.Context, Filter, string, int) (entries []map[string]any, next string, err error) {
	return nil, "", nil
}

func (noAuditLog) View(context.Context, Filter, string, string, string, int) (entries []map[string]any, next string, err error) {
	return nil, "", nil
}

func (noAuditLog) Naming(context.Context, string, int) ([]map[string]any, error) { return nil, nil }

func (noAuditLog) Status(context.Context) Status { return Status{} }

func (noAuditLog) Retain(context.Context) (int64, error) { return 0, nil }

var _ AuditLog = noAuditLog{}

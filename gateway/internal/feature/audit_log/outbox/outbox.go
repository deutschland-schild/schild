// Package outbox writes entries of the audit log next to the change they are about: both are one
// transaction of schild.db (contracts/audit.md section 4). The running gateway moves them to
// audit.db.
//
// The audit log itself writes through an Outbox, and so does a command on the host, which may
// run while the gateway is stopped (ForStore, Open).
package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/audit"
	"github.com/deutschland-schild/schild/contract/jsonx"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Schema of an entry.
const Schema = "schild.audit/0.1"

// TimeFormat of the times in an entry.
const TimeFormat = "2006-01-02T15:04:05Z"

// NodeKey is where the gateway notes the name in its entries at each start, for the commands.
const NodeKey = "node"

// Outbox writes entries into schild.db.
type Outbox struct {
	Store *store.Store
	// NodeName is the name of this gateway in the entries.
	NodeName string
	KeepDays func() int64     // audit_log.keep_days now, 0 is unlimited; nil: 365
	Now      func() time.Time // nil: time.Now
	// Written, when set, gets the entries after their transaction.
	Written func(entries []audit_log.AuditEntry)
}

// ForStore returns the outbox of a command on the host. node is the node name of the entries;
// the name the gateway stored at its last start wins.
func ForStore(ctx context.Context, st *store.Store, node string) *Outbox {
	if n, err := State(ctx, st, NodeKey); err == nil && n != "" {
		node = n
	}
	if node == "" {
		node = "schild"
	}
	return &Outbox{Store: st, NodeName: node}
}

// Open opens the store of a command that changes it, with its outbox: the change
// and its entry are one transaction, also while schild is stopped.
func Open(cfgPath, data string) (*store.Store, *Outbox, error) {
	cfg, _, err := caddy_config.LoadSettings(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(filepath.Join(caddy_config.DataDir(cfg, data), "schild.db"))
	if err != nil {
		return nil, nil, err
	}
	return st, ForStore(context.Background(), st, cfg.NodeName), nil
}

// Change runs write and records the entries of the change in one transaction
// of schild.db (contracts/audit.md section 4). entries builds them from the
// origin of the change, which the handler of the call put into ctx. A change
// without an origin (a member of the group handed it over, the start read it)
// is written alone. The caller may hold its own lock: the transaction is
// around this write only.
func (b *Outbox) Change(ctx context.Context, entries func(o audit_log.Origin) []audit_log.AuditEntry, write func(ctx context.Context) error) error {
	origin, ok := audit_log.OriginOf(ctx)
	if !ok || entries == nil {
		return write(ctx)
	}
	return b.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		rec.Add(entries(origin)...)
		return write(ctx)
	})
}

// object turns a state into a JSON object as the contract compares it.
func object(v any) (map[string]any, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return nil, nil
	}
	return jsonx.ParseObject(raw)
}

// build makes the entry with its id and checks it as the contract does.
func (b *Outbox) build(e audit_log.AuditEntry, id string, now time.Time) (map[string]any, []byte, error) {
	a := audit.Lookup(e.Action)
	if a == nil {
		return nil, nil, fmt.Errorf("audit: unknown action %q", e.Action)
	}
	t := e.Time
	if t.IsZero() {
		t = now
	}
	m := map[string]any{
		"schema": Schema, "id": id, "time": t.UTC().Format(TimeFormat), "node": audit.Text(b.NodeName, 128),
		"class": a.Class, "action": a.Action, "operation": e.Operation, "result": audit.ResultDone, "actor": e.Actor.Object(),
	}
	subject := map[string]any{"kind": a.Subject}
	if e.Subject != "" {
		subject["id"] = e.Subject
	}
	m["subject"] = subject
	if e.Address != "" {
		m["address"] = e.Address
	}
	if e.Website != "" {
		m["website"] = e.Website
	}
	// A cause is a link. A name that is no event id or incident number of
	// the contract (an older store, a test) is left out: it must never be
	// the reason a change is refused.
	switch {
	case eventRE.MatchString(e.Event):
		m["cause"] = map[string]any{"event": e.Event}
	case incidentRE.MatchString(e.Incident):
		m["cause"] = map[string]any{"incident": e.Incident}
	}
	before, err := object(e.Before)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: %s: before: %w", e.Action, err)
	}
	after, err := object(e.After)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: %s: after: %w", e.Action, err)
	}
	c := audit.Diff(a, before, after)
	switch {
	case len(c.Fields) > 0 || c.MoreFields > 0:
		m["change"] = c
	case e.IfChanged:
		// The state is the same before and after, or there was none and
		// is none: the call changed nothing, and there is no entry.
		return nil, nil, errNoChange
	}
	if r := audit.Text(strings.TrimSpace(e.Reason), 500); r != "" {
		m["reason"] = r
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, nil, err
	}
	parsed, _, err := audit.ParseEntry(raw, true)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: %s by %s: %w", e.Action, e.Operation, err)
	}
	return parsed, raw, nil
}

var (
	eventRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	incidentRE = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)
)

// errNoChange: the state before and after an entry is the same.
var errNoChange = errors.New("audit: nothing changed")

// Tx runs a change and writes its entries in one transaction of schild.db:
// f makes the change with the context it gets and notes its entries. An
// error of f, or an entry that cannot be written, rolls the change back.
// Inside f only the store is called (store.InTx).
func (b *Outbox) Tx(ctx context.Context, f func(ctx context.Context, rec *audit_log.Rec) error) error {
	var entries []audit_log.AuditEntry
	err := b.Store.InTx(ctx, func(ctx context.Context) error {
		rec := &audit_log.Rec{}
		if err := f(ctx, rec); err != nil {
			return err
		}
		var err error
		entries, err = b.put(ctx, rec.Entries())
		return err
	})
	if err == nil {
		b.written(entries)
	}
	return err
}

// Write writes entries of a change that is not in schild.db (the rules of a
// repository, a node removed from the group): before the answer, in a
// transaction of their own.
func (b *Outbox) Write(ctx context.Context, entries ...audit_log.AuditEntry) error {
	if len(entries) == 0 {
		return nil
	}
	var written []audit_log.AuditEntry
	err := b.Store.InTx(ctx, func(ctx context.Context) (err error) {
		written, err = b.put(ctx, entries)
		return err
	})
	if err == nil {
		b.written(written)
	}
	return err
}

// put writes entries into the outbox, in the transaction of ctx. An entry
// of a setting whose state is the same before and after is left out
// (AuditEntry.IfChanged), and so is one whose time is past what this node keeps:
// it would draw a number and be dropped at the move, which reads as a hole.
// put returns the entries it wrote.
func (b *Outbox) put(ctx context.Context, entries []audit_log.AuditEntry) ([]audit_log.AuditEntry, error) {
	now := b.Time()
	var written []audit_log.AuditEntry
	for _, e := range entries {
		a := audit.Lookup(e.Action)
		if a == nil {
			return nil, fmt.Errorf("audit: unknown action %q", e.Action)
		}
		// Built once without a number: an entry that says nothing, or does
		// not pass, draws none.
		if _, _, err := b.build(e, "0000000000000000-"+audit.Letter(a.Class)+"-1", now); errors.Is(err, errNoChange) {
			continue
		} else if err != nil {
			return nil, err
		}
		t := e.Time
		if t.IsZero() {
			t = now
		}
		if b.TooOld(a.Class, t.UnixMilli(), now) {
			continue
		}
		id, err := NextID(ctx, b.Store, audit.Letter(a.Class))
		if err != nil {
			return nil, err
		}
		_, raw, err := b.build(e, id, now)
		if err != nil {
			return nil, err
		}
		if err := Put(ctx, b.Store, WaitingEntry{ID: id, TimeMS: t.UnixMilli(), Class: a.Class, Body: raw}); err != nil {
			return nil, err
		}
		written = append(written, e)
	}
	return written, nil
}

// OnChange returns a context for a change that code between the caller and
// the store makes (a setting the app keeps under a key, a rule decision):
// when that code writes the value, f is told what it was and what it is
// now, and the entries f notes are written in the transaction of that
// write. The code in between holds its own locks as before
// (store.OnChange). f is called for every such write under the context and
// notes nothing for a key that is not its own.
func (b *Outbox) OnChange(ctx context.Context, f func(c store.Change, rec *audit_log.Rec) error) context.Context {
	return store.OnChange(ctx, func(ctx context.Context, c store.Change) error {
		rec := &audit_log.Rec{}
		if err := f(c, rec); err != nil {
			return err
		}
		if len(rec.Entries()) == 0 {
			return nil
		}
		entries, err := b.put(ctx, rec.Entries())
		if err != nil {
			return err
		}
		store.AfterCommit(ctx, func() {
			b.written(entries)
		})
		return nil
	})
}

// Once writes entries one time for each key.
func (b *Outbox) Once(ctx context.Context, key string, entries func(ctx context.Context) ([]audit_log.AuditEntry, error)) error {
	if done, err := State(ctx, b.Store, key); err != nil || done != "" {
		return err
	}
	first, err := entries(ctx)
	if err != nil {
		return err
	}
	return b.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		rec.Add(first...)
		return SetState(ctx, b.Store, key, "1")
	})
}

func (b *Outbox) written(entries []audit_log.AuditEntry) {
	if b.Written != nil {
		b.Written(entries)
	}
}

// Time is now, by the clock of the log.
func (b *Outbox) Time() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

// Keeps is audit_log.keep_days, 0 for unlimited.
func (b *Outbox) Keeps() int64 {
	if b.KeepDays == nil {
		return 365
	}
	return b.KeepDays()
}

// TooOld reports whether an entry of a class and time is past what this
// node keeps (contracts/audit.md section 6, without the caps of rows).
func (b *Outbox) TooOld(class string, timeMS int64, now time.Time) bool {
	return len(audit.Delete([]audit.Row{{ID: "x", Class: class, T: timeMS}}, now.UnixMilli(), b.Keeps(), audit.MaxAccessRows)) > 0
}

var _ audit_log.RecordsChanges = (*Outbox)(nil)

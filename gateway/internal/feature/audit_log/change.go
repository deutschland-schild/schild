package audit_log

import (
	"context"
	"encoding/json"
)

// Change runs write and records the entries of the change in one transaction
// of schild.db (contracts/audit.md section 4). entries builds them from the
// origin of the change, which the handler of the call put into ctx. A change
// without an origin (a member of the group handed it over, the start read it)
// is written alone. The caller may hold its own lock: the transaction is
// around this write only.
func (l *Log) Change(ctx context.Context, entries func(o Origin) []Entry, write func(ctx context.Context) error) error {
	o, ok := OriginOf(ctx)
	if !ok || entries == nil {
		return write(ctx)
	}
	return l.Tx(ctx, func(ctx context.Context, rec *Rec) error {
		rec.Add(entries(o)...)
		return write(ctx)
	})
}

// One is the entries of a change with a single entry.
func One(action, subject, website string, before, after any) func(o Origin) []Entry {
	return func(o Origin) []Entry {
		e := o.Entry(action)
		e.Subject, e.Website, e.Before, e.After = subject, website, before, after
		e.IfChanged = true
		return []Entry{e}
	}
}

// AsMap is a value as the JSON object it marshals to.
func AsMap(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

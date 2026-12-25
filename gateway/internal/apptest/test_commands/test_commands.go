//go:build !release

// Package test_commands runs the commands of the host against a gateway of package apptest
// and reads what they leave in the audit log. TEST ONLY.
package test_commands

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands/controltest"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// AuditEntry is an audit entry as a test reads it.
type AuditEntry struct {
	ID        string `json:"id"`
	Class     string `json:"class"`
	Action    string `json:"action"`
	Operation string `json:"operation"`
	Result    string `json:"result"`
	Actor     struct {
		Kind    string `json:"kind"`
		Account string `json:"account"`
	} `json:"actor"`
	Address string `json:"address"`
	Subject struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"subject"`
	Website string `json:"website"`
	Change  struct {
		Fields []struct {
			Field  string `json:"field"`
			Change string `json:"change"`
			Before any    `json:"before"`
			After  any    `json:"after"`
			Hidden string `json:"hidden"`
		} `json:"fields"`
	} `json:"change"`
	// Raw is the entry as it is stored.
	Raw string `json:"-"`
}

// Field returns "<change> <before> -> <after>" of a changed field, "" when
// the entry does not name it.
func (e AuditEntry) Field(pointer string) string {
	for _, f := range e.Change.Fields {
		if f.Field == pointer {
			if f.Hidden != "" {
				return f.Change + " hidden:" + f.Hidden
			}
			b, _ := json.Marshal(f.Before)
			a, _ := json.Marshal(f.After)
			return f.Change + " " + string(b) + " -> " + string(a)
		}
	}
	return ""
}

// AuditEntries returns the entries of the commands on the host in the data
// directory, oldest first: from audit.db and from the outbox, as `schild
// audit` reads them. The gateway writes entries of its own (audit.start,
// config.apply); they are no part of what a command left.
func AuditEntries(t testing.TB, data string) []AuditEntry {
	t.Helper()
	return AuditEntriesOfWay(t, data, author.CLI)
}

// AuditEntriesOfWay is AuditEntries for the entries of another way.
func AuditEntriesOfWay(t testing.TB, data string, way author.Kind) []AuditEntry {
	t.Helper()
	st, err := store.Open(filepath.Join(data, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	l, err := impl.OpenRead(ctx, st, filepath.Join(data, audit_log.FileName), "test-node")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	items, next, err := l.List(ctx, audit_log.Filter{Way: way}, "", audit_log.MaxPage)
	if err != nil || next != "" {
		t.Fatalf("list: %v, next %q", err, next)
	}
	// The running gateway may move an entry between the two reads of List
	// (outbox, then audit.db): then it is there twice and counts once.
	out := make([]AuditEntry, 0, len(items))
	seen := map[string]bool{}
	for i := len(items) - 1; i >= 0; i-- {
		raw, err := json.Marshal(items[i])
		if err != nil {
			t.Fatal(err)
		}
		e := AuditEntry{Raw: string(raw)}
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		if !seen[e.ID] {
			seen[e.ID] = true
			out = append(out, e)
		}
	}
	// Entries of one second keep the order of their numbers.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && auditNumber(out[j].ID) < auditNumber(out[j-1].ID); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// auditNumber is the number of a kept entry of one log.
func auditNumber(id string) int {
	n := 0
	for _, c := range id[strings.LastIndex(id, "-")+1:] {
		n = n*10 + int(c-'0')
	}
	return n
}

// NewAuditEntry runs a command and returns the one entry it left. The entry is
// of a command of the account deploy, without an address, and of the
// operation and action given.
func NewAuditEntry(t testing.TB, data, action, operation string, run func()) AuditEntry {
	t.Helper()
	before := AuditEntries(t, data)
	run()
	after := AuditEntries(t, data)
	if len(after) != len(before)+1 {
		t.Fatalf("%s: %d new entries, want exactly one: %+v", operation, len(after)-len(before), after[len(before):])
	}
	e := after[len(after)-1]
	if e.Action != action || e.Operation != operation || e.Result != "done" || e.Actor.Kind != "cli" || e.Actor.Account != "deploy" || e.Address != "" {
		t.Fatalf("%s: entry %s", operation, e.Raw)
	}
	return e
}

// NoAuditEntry runs a command that fails or changes nothing: it leaves no entry.
func NoAuditEntry(t testing.TB, data, what string, run func()) {
	t.Helper()
	before := len(AuditEntries(t, data))
	run()
	if after := AuditEntries(t, data); len(after) != before {
		t.Fatalf("%s: left an entry: %s", what, after[len(after)-1].Raw)
	}
}

// ServeControl opens the control path of the harness and holds the gateway
// lock, as schild run does. stop ends both, as the end of schild run does.
func ServeControl(t testing.TB, h *apptest.Harness) (data string, stop func()) {
	t.Helper()
	data = filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	srv := controltest.Serve(t, data, h.Gateway.Control)
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			srv.Close()
			release()
		}
	}
	t.Cleanup(stop)
	return data, stop
}

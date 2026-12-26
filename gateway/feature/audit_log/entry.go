package audit_log

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/audit"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// Ways are the ways an entry is made through.
var Ways = []author.Kind{author.Dashboard, author.Agent, author.Integration, author.CLI, author.Config, author.System}

// OperationThrough names the operation of an API, or the subcommand, that made an entry.
func OperationThrough(way author.Kind, operation string) string {
	return way.String() + ":" + operation
}

// Actor of an entry: who made the change.
type Actor struct {
	Kind author.Kind
	// User and Session of the dashboard; Session is the short id, never
	// the token.
	User, Session string
	// ID and Label of an agent token.
	ID, Label string
	// Account of the host, as a command saw it.
	Account string
	// OnBehalfOf is who a portal says it acts for (integration), with ID
	// and Label of its portal key and Session of its session.
	OnBehalfOf string
}

// Dashboard is the actor of a dashboard session.
func Dashboard(user, session string) Actor {
	return Actor{Kind: author.Dashboard, User: user, Session: session}
}

// Agent is the actor of an agent token.
func Agent(id, label string) Actor { return Actor{Kind: author.Agent, ID: id, Label: label} }

// Integration is the actor of a session of the integration API: the portal
// key, the short id of the session and who the portal says it acts for.
func Integration(id, label, session, onBehalfOf string) Actor {
	return Actor{Kind: author.Integration, ID: id, Label: label, Session: session, OnBehalfOf: onBehalfOf}
}

// CLI is the actor of a command on the host.
func CLI(account string) Actor { return Actor{Kind: author.CLI, Account: account} }

// Config is the actor of an applied configuration.
func Config() Actor { return Actor{Kind: author.Config} }

// System is the actor of what schild does itself.
func System() Actor { return Actor{Kind: author.System} }

// Object is the actor as an entry has it.
func (a Actor) Object() map[string]any {
	m := map[string]any{"kind": a.Kind.String()}
	put := func(k, v string, n int) {
		if v = audit.Text(v, n); v != "" {
			m[k] = v
		}
	}
	switch a.Kind {
	case author.Dashboard:
		put("user", a.User, 128)
		put("session", a.Session, 8)
	case author.Agent:
		put("id", a.ID, 64)
		put("label", a.Label, 64)
	case author.Integration:
		put("id", a.ID, 64)
		put("label", a.Label, 64)
		put("session", a.Session, 8)
		put("on_behalf_of", a.OnBehalfOf, 128)
	case author.CLI:
		put("account", a.Account, 128)
	}
	return m
}

// AuditEntry is one entry to write. The class, the kind of the subject and the
// fields whose values are recorded come from the action
// (contracts/audit-actions.json).
type AuditEntry struct {
	Action    string
	Operation string // <way>:<operation id, command or source>
	Actor     Actor
	// Address the call came from; "" on the host.
	Address string
	// Subject is the id of what changed, never an address; "" when the
	// kind alone names it.
	Subject string
	// Website the change belongs to; "" for what is global.
	Website string
	// Event or Incident the call named as its cause; at most one.
	Event    string
	Incident decisions.Incident
	// Before and After are the state of what changed as JSON objects (a
	// struct, a map), nil for not there. Only their difference is stored.
	Before, After any
	// IfChanged: the entry is of a setting, and a call that leaves the
	// state as it was writes none.
	IfChanged bool
	// Reason is text the caller gave, untrusted.
	Reason string
	// Time of the change; zero is now.
	Time time.Time
}

// SessionID is the short id of a session for an entry: eight hex characters
// of the hash of its token, never the token.
func SessionID(tokenHash string) string {
	if len(tokenHash) < 8 {
		return ""
	}
	return strings.ToLower(tokenHash[:8])
}

// Rec collects the entries of one change.
type Rec struct {
	entries []AuditEntry
}

// Add notes an entry; it is written when the transaction of the change
// ends.
func (r *Rec) Add(e ...AuditEntry) {
	if r != nil {
		r.entries = append(r.entries, e...)
	}
}

// Entries are those of the change so far, for who writes them.
func (r *Rec) Entries() []AuditEntry { return r.entries }

// Origin is where a change comes from: the call that asked for it. A
// handler puts it into the context (WithOrigin); the code that makes the
// change, often several calls further down and under its own lock, takes it
// from there and notes the entry with the state before and after, which
// only it knows (Origin.Entry). A change without an origin in its context
// came from no call of this node (a member of the group handed it over, the
// start read it) and writes no entry.
type Origin struct {
	// Operation is <way>:<operation id, command or source>.
	Operation string
	Actor     Actor
	Address   string
	// Reason is text the caller gave, untrusted.
	Reason string
	// Event or Incident the call named as its cause.
	Event    string
	Incident decisions.Incident
}

type originKey struct{}

// WithOrigin returns a context that carries the origin of a change.
func WithOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

// OriginOf returns the origin of a change, false without one. A command of the host is one by
// itself (host_commands.WithCaller), when it says what it is called in the audit log.
func OriginOf(ctx context.Context) (Origin, bool) {
	if o, ok := ctx.Value(originKey{}).(Origin); ok {
		return o, true
	}
	if caller, ok := host_commands.CallerOf(ctx); ok && caller.Operation != "" {
		return Origin{Operation: OperationThrough(author.CLI, caller.Operation), Actor: CLI(caller.HostUser)}, true
	}
	return Origin{}, false
}

// Entry starts the entry of an action from this origin.
func (o Origin) Entry(action string) AuditEntry {
	return AuditEntry{Action: action, Operation: o.Operation, Actor: o.Actor, Address: o.Address, Reason: o.Reason, Event: o.Event, Incident: o.Incident}
}

// One is the entries of a change with a single entry.
func One(action, subject, website string, before, after any) func(o Origin) []AuditEntry {
	return func(o Origin) []AuditEntry {
		e := o.Entry(action)
		e.Subject, e.Website, e.Before, e.After = subject, website, before, after
		e.IfChanged = true
		return []AuditEntry{e}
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

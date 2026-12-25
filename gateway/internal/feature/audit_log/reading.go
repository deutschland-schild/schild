package audit_log

import (
	"fmt"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
)

// FileName of the log in the data directory.
const FileName = "audit.db"

// SizeHintBytes: from this size on the hint audit_size names the growth.
const SizeHintBytes = int64(1) << 30

// Filter of List. An empty field does not narrow.
type Filter struct {
	// From and To bound the time of the entries, [From, To); zero: open.
	From, To time.Time
	Website  string
	Class    string
	// Classes narrows to several classes (the view of an agent).
	Classes   []string
	Action    string
	Way       author.Kind
	Actor     string // token or portal key id
	Subject   string
	SubjectID string
	Session   string
	Event     string
	// Incident: entries whose cause or subject is this incident.
	Incident decisions.Incident
}

// MaxPage is the most entries one List returns.
const MaxPage = 500

// ErrCursor: the cursor of a List is not one of its own.
var ErrCursor = fmt.Errorf("audit: invalid cursor")

// Status of the log for the hints of the dashboard.
type Status struct {
	// Waiting entries in the outbox, and Stuck: they wait because audit.db
	// cannot be written (hint audit_stuck).
	Waiting int
	Stuck   bool
	// SizeBytes of audit.db; Large from SizeHintBytes on (hint audit_size).
	SizeBytes int64
	Large     bool
	// Entries30d and TopActor (a token id, a way) of the last 30 days,
	// filled when Large.
	Entries30d int64
	TopActor   string
}

// RefusedCall is one call that was refused.
type RefusedCall struct {
	// Action the call tried (agent_api.call when the token is unknown).
	Action    string
	Operation string
	Actor     Actor
	Address   string
}

// AskBatch is the most entries one answer carries.
const AskBatch = 500

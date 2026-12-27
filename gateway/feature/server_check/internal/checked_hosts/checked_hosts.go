package checked_hosts

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/server_check"
)

var (
	// ErrNotFound: there is no such host, finding or agent.
	ErrNotFound        = errors.New("hosts: not found")
	ErrTooManyAccepted = errors.New("too many accepted findings")
	ErrCheckRunning    = errors.New("check_running")
	// ErrCheckUnavailable: this gateway has no way to start a check of its server.
	ErrCheckUnavailable    = errors.New("check_unavailable")
	ErrAgentsDisabled      = errors.New("agents disabled")
	ErrFingerprintMismatch = errors.New("fingerprint_mismatch")
	// ErrAgentOfConfig: the agent stands in the config, and only a change there revokes it.
	ErrAgentOfConfig = errors.New("config_agent")
	// ErrAgentChanged: the agent is not pending any more, or is revoked already.
	ErrAgentChanged = errors.New("conflict")
)

// Host is one checked server.
type Host struct {
	ID       string // of an agent the one of the agent
	Hostname string
	Role     string // gateway | agent
	Status   string // ok | findings | silent | waiting | revoked
	Silent   bool   // the agent has not reported for twice the interval
	// LastReportAt is when the newest check started, ReceivedAt when its report came. Both
	// are zero without a report.
	LastReportAt, ReceivedAt time.Time
	Interval                 time.Duration
	// Counts are the open findings of the newest report, without the Accepted ones.
	Counts               server_check.SeverityCounts
	Accepted, Unreadable int64
	// System is nil without a report.
	System *HostSystem
}

// HostSystem is what the newest report says of the server and of the check.
type HostSystem struct {
	Name       string
	EOL        *string // as in the report, nil when it is not known
	DurationMS int64   // of the check
}

// HostDetail is a server with what is stored of it.
type HostDetail struct {
	Host         Host
	Report       json.RawMessage // the newest one as it came, nil without one
	History      []HostReport    // newest first
	LastRejected *RejectedReport
	Accepted     []AcceptedFinding // newest first
	// Annotations are in the order of the findings in Report. This gateway itself has none:
	// its own report has the texts of the gateway already.
	Annotations []FindingAnnotation
}

// HostReport is one kept report.
type HostReport struct {
	ReportID              string
	StartedAt, ReceivedAt time.Time
	Counts                server_check.SeverityCounts
}

// RejectedReport is the newest delivery of an agent that was refused.
type RejectedReport struct {
	At           time.Time
	Code, Detail string
}

// AcceptedFinding is a finding the operator accepted.
type AcceptedFinding struct {
	ID, Subject, Severity, Note string // Subject and Note can be ""
	AcceptedAt                  time.Time
	Active                      bool // it covers a finding of the newest report
}

// FindingAnnotation is what the gateway itself says of a finding: the texts in the report
// of an agent can be anything.
type FindingAnnotation struct {
	ID                 string
	Subject            *string // as in the report
	Title, Explanation string  // "" for a check the gateway does not know
	FixVerified        bool    // the command in the report is one of the gateway's checks
}

// LocalCheck is a check of this server that was asked for.
type LocalCheck struct {
	RequestedAt time.Time
	State       string // queued | running
}

// Agent is an app server whose schild-agent enrolled. Times are zero for what has not
// happened.
type Agent struct {
	ID, Hostname, Label, KeyID, Fingerprint         string
	Status                                          string // pending | enrolled | revoked
	Source                                          string // code | config
	CreatedAt, ConfirmedAt, RevokedAt, LastReportAt time.Time
	Silent                                          bool
}

// Enrolment is what a new agent needs to enrol.
type Enrolment struct {
	Code, Label                         string
	ExpiresAt                           time.Time
	GatewayURL, GatewayName, GatewayPin string
	Command                             string // for the app server, with all of it
}

package servercheck

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// CheckedHosts are the servers of the operator, with their reports, findings and agents.
// Nothing of it leaves the gateway, except to the other gateways of the group.
type CheckedHosts interface {
	// Available is false after a failure at the start. Then no other method may be called.
	Available() bool
	// Hosts returns this gateway first, then the other gateways of the group, then the
	// agents. Pending agents are no hosts yet.
	Hosts(ctx context.Context) ([]Host, error)
	// Host returns ErrNotFound for an id that is not among Hosts.
	Host(ctx context.Context, id string) (*HostDetail, error)
	// AcceptFinding marks an open finding of the newest report as accepted. subject is ""
	// for a finding without one. It returns ErrNotFound without such a host or finding, and
	// ErrTooManyAccepted.
	AcceptFinding(ctx context.Context, hostID, findingID, subject, note string) (*HostDetail, error)
	// ReopenFinding takes an acceptance back. It returns ErrNotFound without one.
	ReopenFinding(ctx context.Context, hostID, findingID, subject string) (*HostDetail, error)
	// RequestLocalCheck returns before the check has run. Its report is among those of this
	// gateway later. It returns ErrCheckRunning or ErrCheckUnavailable when none starts.
	RequestLocalCheck(ctx context.Context) (*LocalCheck, error)
	// Agents returns those with status, or all for "".
	Agents(ctx context.Context, status string) ([]Agent, error)
	// NewEnrolment makes a one-time code for a new agent. The code cannot be read again.
	// ttlMinutes 0 takes the time of the settings. The agent finds the gateway under
	// requestHost, unless the settings name another address. Without agents in the settings
	// it returns ErrAgentsDisabled.
	NewEnrolment(ctx context.Context, label string, ttlMinutes int, requestHost string) (*Enrolment, error)
	// ConfirmAgent enrols a pending agent, whose reports count from then on. label "" keeps
	// the one of the enrolment. It returns ErrNotFound, ErrAgentChanged or
	// ErrFingerprintMismatch.
	ConfirmAgent(ctx context.Context, id, fingerprint, label string) (*Agent, error)
	// RevokeAgent ends the trust in an agent for good, also in a pending one. It returns
	// ErrNotFound, ErrAgentChanged or ErrAgentOfConfig.
	RevokeAgent(ctx context.Context, id, note string) (*Agent, error)
}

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
	Counts               SeverityCounts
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
	Counts                SeverityCounts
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

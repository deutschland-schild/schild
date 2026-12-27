package internal

import (
	"encoding/json"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/server_check"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/checked_hosts"
)

// The types of the client dashboard API v0.3 (contracts/api/client-dashboard.openapi.yaml,
// schemas HostSummary to Enrolment), each with the function that fills it.

// HostSummary is one host in the list.
type HostSummary struct {
	ID              string                      `json:"id"`
	Hostname        string                      `json:"hostname"`
	Role            string                      `json:"role"`
	AgentID         *string                     `json:"agent_id"`
	Status          string                      `json:"status"`
	Silent          bool                        `json:"silent"`
	LastReportAt    *string                     `json:"last_report_at"`
	ReceivedAt      *string                     `json:"received_at"`
	IntervalMinutes *int                        `json:"interval_minutes"`
	DurationMS      *int64                      `json:"duration_ms"`
	Counts          server_check.SeverityCounts `json:"counts"`
	// Accepted: findings of the newest report that are accepted (FEAT-16)
	// and therefore not in Counts.
	Accepted   int64   `json:"accepted"`
	Unreadable int64   `json:"unreadable"`
	OS         *HostOS `json:"os"`
}

// HostOS is HostSummary.os.
type HostOS struct {
	Name string  `json:"name"`
	EOL  *string `json:"eol"`
}

// HostPage is listHosts.
type HostPage struct {
	Items      []HostSummary `json:"items"`
	NextCursor *string       `json:"next_cursor"`
}

// HostDetail is getHost. Report is the stored report bytes unchanged.
type HostDetail struct {
	Host         HostSummary     `json:"host"`
	Report       json.RawMessage `json:"report"`
	History      []HostReportRef `json:"history"`
	LastRejected *Rejected       `json:"last_rejected"`
	// Accepted findings of this host (FEAT-16), newest first.
	Accepted []AcceptedFinding `json:"accepted"`
	// Annotations (agent hosts only, v0.3 amendment): the gateway's own
	// text per finding, same order as report.findings.
	Annotations []FindingAnnotation `json:"annotations,omitempty"`
}

// HostReportRef is one kept report.
type HostReportRef struct {
	ReportID   string                      `json:"report_id"`
	StartedAt  string                      `json:"started_at"`
	ReceivedAt string                      `json:"received_at"`
	Counts     server_check.SeverityCounts `json:"counts"`
}

// Rejected is the newest rejected delivery of an agent.
type Rejected struct {
	At     string `json:"at"`
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// AcceptedFinding is one entry of HostDetail.accepted.
type AcceptedFinding struct {
	ID         string  `json:"id"`
	Subject    *string `json:"subject"`
	Severity   string  `json:"severity"`
	Note       *string `json:"note"`
	AcceptedAt string  `json:"accepted_at"`
	Active     bool    `json:"active"`
}

// FindingAnnotation is the gateway-side text of one agent finding.
type FindingAnnotation struct {
	ID          string  `json:"id"`
	Subject     *string `json:"subject"`
	Title       *string `json:"title"`
	Explanation *string `json:"explanation"`
	FixVerified bool    `json:"fix_verified"`
}

// LocalCheckRun is runLocalCheck.
type LocalCheckRun struct {
	RequestedAt string `json:"requested_at"`
	State       string `json:"state"`
}

// Agent is one enrolled, pending or revoked agent.
type Agent struct {
	ID           string  `json:"id"`
	Hostname     string  `json:"hostname"`
	Label        *string `json:"label"`
	KeyID        string  `json:"keyid"`
	Fingerprint  string  `json:"fingerprint"`
	Status       string  `json:"status"`
	Source       string  `json:"source"`
	CreatedAt    string  `json:"created_at"`
	ConfirmedAt  *string `json:"confirmed_at"`
	RevokedAt    *string `json:"revoked_at"`
	LastReportAt *string `json:"last_report_at"`
	Silent       bool    `json:"silent"`
}

// AgentPage is listAgents.
type AgentPage struct {
	Items      []Agent `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// Enrolment is createEnrolment's answer (the code is shown once).
type Enrolment struct {
	Code        string  `json:"code"`
	ExpiresAt   string  `json:"expires_at"`
	Label       *string `json:"label"`
	GatewayURL  string  `json:"gateway_url"`
	GatewayName string  `json:"gateway_name"`
	GatewayPin  string  `json:"gateway_pin"`
	Command     string  `json:"command"`
}

func hostSummaryOf(h checked_hosts.Host) HostSummary {
	interval := int(h.Interval / time.Minute)
	view := HostSummary{ID: h.ID, Hostname: h.Hostname, Role: h.Role, Status: h.Status, Silent: h.Silent,
		LastReportAt: formatTimeOrNil(h.LastReportAt), ReceivedAt: formatTimeOrNil(h.ReceivedAt), IntervalMinutes: &interval,
		Counts: h.Counts, Accepted: h.Accepted, Unreadable: h.Unreadable}
	if h.Role == "agent" {
		view.AgentID = &h.ID
	}
	if h.System != nil {
		view.OS, view.DurationMS = &HostOS{Name: h.System.Name, EOL: h.System.EOL}, &h.System.DurationMS
	}
	return view
}

func hostDetailOf(d *checked_hosts.HostDetail) HostDetail {
	view := HostDetail{Host: hostSummaryOf(d.Host), Report: d.Report, History: []HostReportRef{}, Accepted: []AcceptedFinding{}}
	for _, r := range d.History {
		view.History = append(view.History, HostReportRef{ReportID: r.ReportID, StartedAt: formatTime(r.StartedAt), ReceivedAt: formatTime(r.ReceivedAt), Counts: r.Counts})
	}
	if r := d.LastRejected; r != nil {
		view.LastRejected = &Rejected{At: formatTime(r.At), Code: r.Code, Detail: r.Detail}
	}
	for _, f := range d.Accepted {
		view.Accepted = append(view.Accepted, AcceptedFinding{ID: f.ID, Subject: textOrNil(f.Subject), Severity: f.Severity, Note: textOrNil(f.Note),
			AcceptedAt: formatTime(f.AcceptedAt), Active: f.Active})
	}
	for _, a := range d.Annotations {
		view.Annotations = append(view.Annotations, FindingAnnotation{ID: a.ID, Subject: a.Subject, Title: textOrNil(a.Title),
			Explanation: textOrNil(a.Explanation), FixVerified: a.FixVerified})
	}
	return view
}

func agentOf(a checked_hosts.Agent) Agent {
	return Agent{ID: a.ID, Hostname: a.Hostname, Label: textOrNil(a.Label), KeyID: a.KeyID, Fingerprint: a.Fingerprint, Status: a.Status, Source: a.Source,
		CreatedAt: formatTime(a.CreatedAt), ConfirmedAt: formatTimeOrNil(a.ConfirmedAt), RevokedAt: formatTimeOrNil(a.RevokedAt),
		LastReportAt: formatTimeOrNil(a.LastReportAt), Silent: a.Silent}
}

func enrolmentOf(e *checked_hosts.Enrolment) Enrolment {
	return Enrolment{Code: e.Code, ExpiresAt: formatTime(e.ExpiresAt), Label: textOrNil(e.Label), GatewayURL: e.GatewayURL,
		GatewayName: e.GatewayName, GatewayPin: e.GatewayPin, Command: e.Command}
}

func formatTimeOrNil(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := formatTime(t)
	return &s
}

func textOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

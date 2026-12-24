package impl

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"regexp"

	"github.com/deutschland-schild/schild/contract/audit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// The audit log in the dashboard (FEAT-16, contracts/audit.md). Every
// writing operation notes its entry in the transaction of its change:
// s.audit.Tx around the calls of the store, or s.audit.OnChange when the
// app writes the value. GET /audit reads the log.

// auditActor is the actor of a dashboard call: the user and the short id of the
// session, never its token.
func (s *DashboardService) auditActor(r *http.Request) audit_log.Actor {
	if se := sessionOf(r); se != nil {
		return audit_log.Dashboard(se.User, audit_log.SessionID(se.TokenHash))
	}
	return audit_log.Actor{Kind: audit_log.WayDashboard}
}

// callerAddress is the address of an audit entry, "" when it is not known.
func (s *DashboardService) callerAddress(r *http.Request) string {
	ip, _ := s.caller(r)
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

// caller is who sent the request, and how that is known (dashboard.Call.Attribution).
func (s *DashboardService) caller(r *http.Request) (netip.Addr, string) {
	res := s.hotPath.ClientOf(r)
	attr := res.Attribution
	if res.IP.IsLoopback() {
		attr = "localhost"
	}
	return res.IP, attr
}

// newAuditEntry starts the entry of an operation of the dashboard API.
func (s *DashboardService) newAuditEntry(r *http.Request, action, operation string) audit_log.AuditEntry {
	return audit_log.AuditEntry{Action: action, Operation: audit_log.WayDashboard + ":" + operation, Actor: s.auditActor(r), Address: s.callerAddress(r), Time: s.now()}
}

// countRefusedCall counts a call that was refused: a failed sign-in, a wrong setup
// code or current password, too many attempts. It names no user: what was
// typed there may be a password.
func (s *DashboardService) countRefusedCall(r *http.Request, action, operation string) {
	s.audit.Refused(audit_log.RefusedCall{Action: action, Operation: audit_log.WayDashboard + ":" + operation,
		Actor: audit_log.Actor{Kind: audit_log.WayDashboard}, Address: s.callerAddress(r)})
}

// auditEntryWritten answers when err says that the entry of a change is missing
// (dashboard.Written).
func (s *DashboardService) auditEntryWritten(w http.ResponseWriter, err error) bool {
	return dashboard.Written(w, s.log, err)
}

var (
	auditActionPattern   = regexp.MustCompile(`^[a-z][a-z_]*\.[a-z][a-z_]*$`)
	auditActorPattern    = regexp.MustCompile(`^(tok|pk)_[0-9a-f]{12}$`)
	auditSubjectPattern  = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)
	auditSessionPattern  = regexp.MustCompile(`^[0-9a-f]{8}$`)
	auditUUIDPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	auditIncidentPattern = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)
	auditWebsitePattern  = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]*$`)
)

// auditPage is the answer of listAudit.
type auditPage struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

// listAudit answers GET /audit: the audit log, newest first.
func (s *DashboardService) listAudit(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	f := audit_log.Filter{
		From: q.time("from"), To: q.time("to"),
		Website:   q.str("website", 253, auditWebsitePattern),
		Class:     q.enum("class", audit.ClassChange, audit.ClassCredential, audit.ClassPrivacy, audit.ClassAccess, audit.ClassRefused),
		Action:    q.str("action", 64, auditActionPattern),
		Way:       q.enum("way", audit_log.WayDashboard, audit_log.WayAgent, audit_log.WayIntegration, audit_log.WayCLI, audit_log.WayConfig, audit_log.WaySystem),
		Actor:     q.str("actor", 16, auditActorPattern),
		Subject:   q.str("subject", 32, auditSubjectPattern),
		SubjectID: q.str("subject_id", 253, nil),
		Session:   q.str("session", 8, auditSessionPattern),
		Event:     q.str("event", 36, auditUUIDPattern),
		Incident:  q.str("incident", 9, auditIncidentPattern),
	}
	limit := q.limit()
	cursor := r.URL.Query().Get("cursor")
	if len(cursor) > 64 {
		q.errs = append(q.errs, dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
	}
	if q.failed(w) {
		return
	}
	items, next, err := s.audit.List(r.Context(), f, cursor, limit)
	if err != nil {
		if errors.Is(err, audit_log.ErrCursor) {
			invalid(w, "Ungültige Anfrage.", dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
			return
		}
		s.internal(w, err)
		return
	}
	page := auditPage{Items: items, NextCursor: textOrNil(next)}
	if page.Items == nil {
		page.Items = []map[string]any{}
	}
	writeJSON(w, 200, page)
}

// asOperation names the operation of a writing route (its operationId in the API
// document) and puts the origin of its change into the context of every
// call. The names are what the audit log is checked against: every writing
// route is an operation of an action, or one that is listed as not audited
// (contracts/audit-actions.json).
func (s *DashboardService) asOperation(operation string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r.WithContext(context.WithValue(s.withAuditOrigin(r, operation), operationContextKey{}, operation)))
	}
}

type operationContextKey struct{}

// operationOf is what asOperation named, "" on a reading route.
func operationOf(r *http.Request) string {
	o, _ := r.Context().Value(operationContextKey{}).(string)
	return o
}

// withAuditOrigin puts the origin of a change into the context of a call: the
// operation, the session and the address. The app notes the entry where it
// makes the change (audit_log.Origin).
func (s *DashboardService) withAuditOrigin(r *http.Request, operation string) context.Context {
	return audit_log.WithOrigin(r.Context(), s.auditOrigin(r, operation))
}

func (s *DashboardService) auditOrigin(r *http.Request, operation string) audit_log.Origin {
	return audit_log.Origin{Operation: audit_log.WayDashboard + ":" + operation, Actor: s.auditActor(r), Address: s.callerAddress(r)}
}

// auditWebsite is the website of an entry: the site of an event or
// incident when it is the id of a website, "" for what is global.
func auditWebsite(site string) string {
	if len(site) > 253 || !auditWebsitePattern.MatchString(site) {
		return ""
	}
	return site
}

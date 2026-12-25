package impl

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/audit"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// The audit log in the agent API (FEAT-16, contracts/audit.md). A write
// carries the origin of its change in its context (the token, the address,
// the operation); the code that stores the change notes the entry there. A
// call that was refused is counted (contracts/audit.md section 5). A token
// writes at most audit.TokenEntriesPerHour entries an hour.

const opListAudit = "listAgentAudit"

// auditPage is the answer of listAgentAudit.
type auditPage struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

var (
	auditActionPattern  = regexp.MustCompile(`^[a-z][a-z_]*\.[a-z][a-z_]*$`)
	auditActorPattern   = regexp.MustCompile(`^(tok|pk)_[0-9a-f]{12}$`)
	auditSubjectPattern = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)
	auditWebsitePattern = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]{0,252}$`)
	auditUUIDPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	auditTimePattern    = regexp.MustCompile(`^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// auditActionOf is the action an operation of the agent API writes, for a call
// that was refused: "" when it writes none.
var auditActionOf = func() map[string]string {
	m := map[string]string{}
	for _, a := range audit.Actions.Actions {
		for _, o := range a.Operations {
			if _, ok := m[o]; !ok {
				m[o] = a.Action
			}
		}
	}
	return m
}()

// auditedWrite reports whether a write operation writes audit entries:
// every write but the ones the catalogue lists as not audited.
func auditedWrite(op string) bool {
	return op != contractapi.OpSyncFirewall && op != contractapi.OpTestRequest
}

// callerAddress is the address a call came from.
func callerAddress(r *http.Request) string {
	p, _ := clientip.Peer(r.RemoteAddr)
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

// originOf is the origin of a change a token asks for.
func originOf(r *http.Request, token *store.AgentToken, op string) audit_log.Origin {
	return audit_log.Origin{Operation: audit_log.OperationThrough(author.Agent, op), Actor: audit_log.Agent(token.ID, token.Label), Address: callerAddress(r)}
}

// entryOf starts the entry of the call of r from its origin.
func entryOf(r *http.Request, action string) audit_log.AuditEntry {
	o, _ := audit_log.OriginOf(r.Context())
	return o.Entry(action)
}

// refusedCall counts a call that was refused: with the action it tried when
// it is a write, as a call of the API otherwise. token is nil for one
// that is unknown.
func (s *AgentAPIService) refusedCall(r *http.Request, token *store.AgentToken, op string) {
	refused := audit_log.RefusedCall{Action: "agent_api.call", Operation: audit_log.OperationThrough(author.Agent, "any"), Actor: audit_log.Actor{Kind: author.Agent}, Address: callerAddress(r)}
	if token != nil {
		refused.Actor = audit_log.Agent(token.ID, token.Label)
	}
	if action := auditActionOf[audit_log.OperationThrough(author.Agent, op)]; action != "" && op != "" {
		refused.Action, refused.Operation = action, audit_log.OperationThrough(author.Agent, op)
	}
	s.auditLog.Refused(refused)
}

// auditWritten answers an error of an entry that is written after its change (a
// change that is not in schild.db): the change stands, and the answer says
// so.
func (s *AgentAPIService) auditWritten(w http.ResponseWriter, err error) bool {
	if err == nil {
		return true
	}
	s.log.Error("audit log: the entry of a change could not be written; the change stands", "err", err)
	writeProblem(w, http.StatusInternalServerError, "audit_not_written", "The change is made, but its entry in the audit log could not be written. Details are in the server log.")
	return false
}

// listAudit answers listAgentAudit: what was changed and by which token,
// newest first. An agent sees changes and credentials, without sign-ins,
// refused calls and privacy entries, and without names of people, sessions
// and the address of a call (audit.View): what an agent reads may leave the
// server.
func (s *AgentAPIService) listAudit(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	bad := false
	str := func(name string, re *regexp.Regexp) string {
		v := query.Get(name)
		if v != "" && (len(v) > 253 || re != nil && !re.MatchString(v)) {
			bad = true
		}
		return v
	}
	at := func(name string) time.Time {
		v := query.Get(name)
		if v == "" {
			return time.Time{}
		}
		t, err := time.Parse("2006-01-02T15:04:05Z", v)
		if err != nil || !auditTimePattern.MatchString(v) {
			bad = true
		}
		return t
	}
	var incident decisions.Incident
	if v := query.Get("incident"); v != "" {
		var err error
		incident, err = decisions.ParseIncident(v)
		bad = bad || err != nil
	}
	filter := audit_log.Filter{From: at("from"), To: at("to"), Website: str("website", auditWebsitePattern), Action: str("action", auditActionPattern),
		Actor: str("actor", auditActorPattern), Subject: str("subject", auditSubjectPattern), SubjectID: str("subject_id", nil),
		Event: str("event", auditUUIDPattern), Incident: incident}
	switch class := query.Get("class"); class {
	case "":
	case audit.ClassChange, audit.ClassCredential:
		filter.Class = class
	default:
		bad = true
	}
	filter.Way, _ = author.ParseKind(query.Get("way")) // none: every one
	bad = bad || query.Get("way") != "" && !slices.Contains(audit_log.Ways, filter.Way)
	limit := 50
	if v := query.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > contractapi.MaxRows {
			bad = true
		}
		limit = n
	}
	cursor := query.Get("cursor")
	if bad || len(cursor) > 64 {
		writeProblem(w, http.StatusBadRequest, "invalid", "A filter is not valid. Times are 2026-10-26T12:00:00Z, class is change or credential, limit is 1 to 200.")
		return
	}
	items, next, err := s.auditLog.View(r.Context(), filter, audit.ViewAgent, "", cursor, limit)
	if errors.Is(err, audit_log.ErrCursor) {
		writeProblem(w, http.StatusBadRequest, "invalid", "The cursor is not one of this list.")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "The audit log could not be read.")
		return
	}
	page := auditPage{Items: items}
	if page.Items == nil {
		page.Items = []map[string]any{}
	}
	if next != "" {
		page.NextCursor = &next
	}
	if call, ok := r.Context().Value(agentCallKey{}).(*agentCall); ok {
		call.rows = len(page.Items)
	}
	writeJSON(w, page)
}

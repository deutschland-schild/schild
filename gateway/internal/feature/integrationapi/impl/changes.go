package impl

import (
	"net/http"
	"strconv"
	"time"

	"github.com/deutschland-schild/schild/contract/audit"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// changePage is the answer of listChanges: the changes of the website's
// protection a portal may make, newest first, as the audit log keeps them
// (contracts/audit.md, view website). Who of the operator made a change is
// not said.
type changePage struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

func (s *IntegrationAPIService) listChanges(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	q := r.URL.Query()
	page := changePage{Items: []map[string]any{}}
	if s.auditLog == nil {
		writeJSON(w, page)
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > contract.MaxRows {
			writeInvalidParameter(w, "limit", "1 to 200")
			return
		}
		limit = n
	}
	var f audit_log.Filter
	var err error
	if v := q.Get("from"); v != "" {
		if f.From, err = time.Parse(time.RFC3339, v); err != nil {
			writeInvalidParameter(w, "from", "RFC 3339 time")
			return
		}
	}
	if v := q.Get("to"); v != "" {
		if f.To, err = time.Parse(time.RFC3339, v); err != nil {
			writeInvalidParameter(w, "to", "RFC 3339 time")
			return
		}
	}
	if df := s.dataFrom(r.Context(), session.Website); f.From.Before(df) {
		f.From = df
	}
	cursor := q.Get("cursor")
	if len(cursor) > 128 {
		writeInvalidParameter(w, "cursor", "the next_cursor of the page before")
		return
	}
	items, next, err := s.auditLog.View(r.Context(), f, audit.ViewWebsite, session.Website, cursor, limit)
	if err != nil {
		writeInvalidParameter(w, "cursor", "the next_cursor of the page before")
		return
	}
	page.Items = append(page.Items, items...)
	if next != "" {
		page.NextCursor = &next
	}
	writeJSON(w, page)
}

// countChange takes one change out of the budgets of the website and of the
// gateway.
func (s *IntegrationAPIService) countChange(w http.ResponseWriter, r *http.Request) bool {
	caller := callerOf(r)
	ok, retry := s.changeBudget.take(caller.session.Website, s.settings.WritesPerHour, s.settings.GatewayWritesPerHour, s.now())
	if !ok {
		s.noteRefusedCall(r, caller)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeProblem(w, http.StatusTooManyRequests, contract.CodeWriteBudget, "Too many changes within an hour, of this website or of all portals of this gateway.")
	}
	return ok
}

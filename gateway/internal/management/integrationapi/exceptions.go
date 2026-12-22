package integrationapi

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/audit"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/management/agentapi"
)

// client is what a session sees of a client address: its network (/24,
// /48) and a pseudonym of this website, and the address itself only in a
// session with addresses full. An address the gateway no longer keeps is
// nothing.
func (s *Server) client(c *contract.Claims, ip string) Client {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Client{}
	}
	out := Client{Network: contractapi.ClientNet(a), Pseudonym: contractapi.ClientPseudonym(s.pseudonymKey(c.Website), a)}
	if c.Addresses == contract.AddressesFull {
		out.Address = a.Unmap().String()
	}
	return out
}

// ---------------------------------------------------------------- exceptions

// ExceptionDeps are the rule exceptions, implemented by the app. Every call
// names the website of the session; the app answers and changes nothing of
// another website.
type ExceptionDeps struct {
	// List returns the exceptions of one website.
	List func(ctx context.Context, website string) []contractapi.RuleException
	// Create sets an exception as the portal key. It refuses with
	// contract.CodeExceptionCap when the website holds
	// contract.MaxExceptionsPerWebsite set through this API.
	Create func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error)
	// Remove takes out of an exception of the website the rules that were
	// set through this API. found is false for an unknown key and for a key
	// of another website; own is false for an exception that holds no such
	// rule.
	Remove func(ctx context.Context, website, key string, reason, keyID, label string) (found, own bool, err error)
}

// Exception is a rule exception of the website: a rule that no longer looks
// at one named value on one path.
type Exception struct {
	// Key is the id of the exception (ADR-0006).
	Key        string   `json:"id"`
	Path       string   `json:"path"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"`
	Rules      []string `json:"rules"`
	// Reason as given with createException; empty for an exception of the
	// operator.
	Reason string `json:"reason"`
	// SetBy is portal (through this API) or operator.
	SetBy string `json:"set_by"`
	// Removable: removeException takes out the rules set through this API.
	// False for an exception that holds none.
	Removable bool   `json:"removable"`
	Created   string `json:"created"`
}

// ExceptionList is the answer of listExceptions.
type ExceptionList struct {
	Items []Exception `json:"items"`
	// Max this website may hold through this API.
	Max int `json:"max"`
}

func exception(x contractapi.RuleException) Exception {
	out := Exception{Key: x.Key, Path: x.Path, Target: x.Target, Repository: x.Repository, Rules: x.Rules, SetBy: "operator", Created: x.Created}
	if out.Rules == nil {
		out.Rules = []string{}
	}
	if x.SetBy == contractapi.SetByIntegration {
		out.SetBy, out.Removable, out.Reason = "portal", true, text(x.Reason, contractapi.MaxReason)
	}
	return out
}

func (s *Server) exceptionsOff(w http.ResponseWriter) bool {
	if s.Exceptions == nil {
		Problem(w, http.StatusNotFound, "not_found", "This gateway runs no rules a website could except from.")
		return true
	}
	return false
}

func (s *Server) listExceptions(w http.ResponseWriter, r *http.Request) {
	if s.exceptionsOff(w) {
		return
	}
	c := callerOf(r).session
	out := ExceptionList{Items: []Exception{}, Max: contract.MaxExceptionsPerWebsite}
	for _, x := range s.Exceptions.List(r.Context(), c.Website) {
		if x.Website == c.Website {
			out.Items = append(out.Items, exception(x))
		}
	}
	writeJSON(w, out)
}

// reasonOK: a reason is 1 to 300 bytes of text without control characters.
func reasonOK(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && len(s) <= contractapi.MaxReason && contractapi.Sanitize(s, contractapi.MaxReason) == s
}

// budget takes one change out of the budgets of the website and of the
// gateway.
func (s *Server) budget(w http.ResponseWriter, r *http.Request) bool {
	c := callerOf(r)
	ok, retry := s.writes.take(c.session.Website, s.cfg().WritesPerHour, s.cfg().GatewayWritesPerHour, s.now())
	if !ok {
		s.refused(r, c)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		Problem(w, http.StatusTooManyRequests, contract.CodeWriteBudget, "Too many changes within an hour, of this website or of all portals of this gateway.")
	}
	return ok
}

func (s *Server) exceptionFailed(w http.ResponseWriter, err error) {
	var ref *agentapi.ErrExceptionRefused
	if errors.As(err, &ref) {
		detail := ref.Detail
		// The texts of the app name operations of the agent API.
		switch ref.Code {
		case "not_found":
			detail = "The website of this session is gone."
		case contractapi.CodeUnknownRule:
			detail = "A named rule does not run on this gateway. Take the rule of an event (getEvent, matches)."
		}
		Problem(w, ref.Status, ref.Code, detail)
		return
	}
	if s.Log != nil {
		s.Log.Warn("integration API: exception not stored", "err", err)
	}
	Problem(w, http.StatusInternalServerError, "internal", "The exception could not be stored. Nothing changed.")
}

// ExceptionRequest is the body of createException. The website is the one
// of the session and is not named.
type ExceptionRequest struct {
	Path       string   `json:"path"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"`
	Rules      []string `json:"rules"`
	Reason     string   `json:"reason"`
}

func (s *Server) createException(w http.ResponseWriter, r *http.Request) {
	if s.exceptionsOff(w) {
		return
	}
	c := callerOf(r)
	var in ExceptionRequest
	if !readBody(w, r, &in) {
		return
	}
	if in.Repository == "" {
		in.Repository = contractapi.ExceptionCRS
	}
	if in.Repository != contractapi.ExceptionCRS {
		Problem(w, http.StatusBadRequest, contractapi.CodeNotSupported, "This API sets exceptions of repository crs only. Rules of the operator and of other repositories stay with the operator.")
		return
	}
	req := contractapi.ExceptionRequest{Website: c.session.Website, Path: in.Path, Target: in.Target, Repository: in.Repository, Rules: in.Rules, Reason: in.Reason}
	if !contractapi.ValidException(req) {
		invalid(w, "body", "path (e.g. /checkout), target (ARGS:name, REQUEST_COOKIES:name or REQUEST_HEADERS:name), rules (1 to 16 ids of detection rules of the Core Rule Set)")
		return
	}
	if !reasonOK(in.Reason) {
		invalid(w, "reason", "1 to 300 bytes of text; it is kept in the audit log")
		return
	}
	if !s.budget(w, r) {
		return
	}
	x, err := s.Exceptions.Create(r.Context(), req, c.key.ID, c.key.Label)
	if err != nil {
		s.exceptionFailed(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, exception(x))
}

// RemoveRequest is the body of removeException.
type RemoveRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) removeException(w http.ResponseWriter, r *http.Request) {
	if s.exceptionsOff(w) {
		return
	}
	c := callerOf(r)
	key := r.PathValue("id")
	var in RemoveRequest
	if !readBody(w, r, &in) {
		return
	}
	if !reasonOK(in.Reason) {
		invalid(w, "reason", "1 to 300 bytes of text; it is kept in the audit log")
		return
	}
	notFound := func() { Problem(w, http.StatusNotFound, "not_found", "No such exception of this website.") }
	if !contractapi.ValidExceptionKey(key) {
		notFound()
		return
	}
	if !s.budget(w, r) {
		return
	}
	found, own, err := s.Exceptions.Remove(r.Context(), c.session.Website, key, in.Reason, c.key.ID, c.key.Label)
	switch {
	case err != nil:
		s.exceptionFailed(w, err)
	case !found:
		notFound()
	case !own:
		Problem(w, http.StatusConflict, contract.CodeNotOwn, "The operator set this exception. This API removes only what was set through it.")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---------------------------------------------------------------- changes

// ChangePage is the answer of listChanges: the changes of the website's
// protection a portal may make, newest first, as the audit log keeps them
// (contracts/audit.md, view website). Who of the operator made a change is
// not said.
type ChangePage struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

func (s *Server) listChanges(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r).session
	q := r.URL.Query()
	page := ChangePage{Items: []map[string]any{}}
	if s.Audit == nil {
		writeJSON(w, page)
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > contract.MaxRows {
			invalid(w, "limit", "1 to 200")
			return
		}
		limit = n
	}
	var f auditlog.Filter
	var err error
	if v := q.Get("from"); v != "" {
		if f.From, err = time.Parse(time.RFC3339, v); err != nil {
			invalid(w, "from", "RFC 3339 time")
			return
		}
	}
	if v := q.Get("to"); v != "" {
		if f.To, err = time.Parse(time.RFC3339, v); err != nil {
			invalid(w, "to", "RFC 3339 time")
			return
		}
	}
	if df := s.dataFrom(r.Context(), c.Website); f.From.Before(df) {
		f.From = df
	}
	cursor := q.Get("cursor")
	if len(cursor) > 128 {
		invalid(w, "cursor", "the next_cursor of the page before")
		return
	}
	items, next, err := s.Audit.View(r.Context(), f, audit.ViewWebsite, c.Website, cursor, limit)
	if err != nil {
		invalid(w, "cursor", "the next_cursor of the page before")
		return
	}
	page.Items = append(page.Items, items...)
	if next != "" {
		page.NextCursor = &next
	}
	writeJSON(w, page)
}

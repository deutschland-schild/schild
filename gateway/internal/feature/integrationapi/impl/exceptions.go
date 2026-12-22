package impl

import (
	"errors"
	"net/http"
	"strings"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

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

// exceptionList is the answer of listExceptions.
type exceptionList struct {
	Items []Exception `json:"items"`
	// Max this website may hold through this API.
	Max int `json:"max"`
}

// exceptionRequest is the body of createException. The website is the one
// of the session and is not named.
type exceptionRequest struct {
	Path       string   `json:"path"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"`
	Rules      []string `json:"rules"`
	Reason     string   `json:"reason"`
}

// removeExceptionRequest is the body of removeException.
type removeExceptionRequest struct {
	Reason string `json:"reason"`
}

// exceptionSuggestion is the answer of suggestException (GET /events/{event}/exception).
type exceptionSuggestion struct {
	EventID  string   `json:"event_id"`
	Path     string   `json:"path"`
	Rules    []string `json:"rules"`
	Targets  []string `json:"targets,omitempty"`
	Eligible bool     `json:"eligible"`
	Reason   string   `json:"reason,omitempty"`
}

func (s *IntegrationAPIService) listExceptions(w http.ResponseWriter, r *http.Request) {
	if s.refuseWithoutExceptions(w) {
		return
	}
	session := callerOf(r).session
	out := exceptionList{Items: []Exception{}, Max: contract.MaxExceptionsPerWebsite}
	for _, x := range s.exceptions.List(r.Context(), session.Website) {
		if x.Website == session.Website {
			out.Items = append(out.Items, toException(x))
		}
	}
	writeJSON(w, out)
}

func (s *IntegrationAPIService) createException(w http.ResponseWriter, r *http.Request) {
	if s.refuseWithoutExceptions(w) {
		return
	}
	caller := callerOf(r)
	var in exceptionRequest
	if !readBody(w, r, &in) {
		return
	}
	if in.Repository == "" {
		in.Repository = contractapi.ExceptionCRS
	}
	if in.Repository != contractapi.ExceptionCRS {
		writeProblem(w, http.StatusBadRequest, contractapi.CodeNotSupported, "This API sets exceptions of repository crs only. Rules of the operator and of other repositories stay with the operator.")
		return
	}
	req := contractapi.ExceptionRequest{Website: caller.session.Website, Path: in.Path, Target: in.Target, Repository: in.Repository, Rules: in.Rules, Reason: in.Reason}
	if !contractapi.ValidException(req) {
		writeInvalidParameter(w, "body", "path (e.g. /checkout), target (ARGS:name, REQUEST_COOKIES:name or REQUEST_HEADERS:name), rules (1 to 16 ids of detection rules of the Core Rule Set)")
		return
	}
	if !reasonOK(in.Reason) {
		writeInvalidParameter(w, "reason", "1 to 300 bytes of text; it is kept in the audit log")
		return
	}
	if !s.countChange(w, r) {
		return
	}
	x, err := s.exceptions.Create(r.Context(), req, caller.key.ID, caller.key.Label)
	if err != nil {
		s.writeExceptionProblem(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, toException(x))
}

func (s *IntegrationAPIService) removeException(w http.ResponseWriter, r *http.Request) {
	if s.refuseWithoutExceptions(w) {
		return
	}
	caller := callerOf(r)
	key := r.PathValue("id")
	var in removeExceptionRequest
	if !readBody(w, r, &in) {
		return
	}
	if !reasonOK(in.Reason) {
		writeInvalidParameter(w, "reason", "1 to 300 bytes of text; it is kept in the audit log")
		return
	}
	notFound := func() { writeProblem(w, http.StatusNotFound, "not_found", "No such exception of this website.") }
	if !contractapi.ValidExceptionKey(key) {
		notFound()
		return
	}
	if !s.countChange(w, r) {
		return
	}
	found, own, err := s.exceptions.Remove(r.Context(), caller.session.Website, key, in.Reason, caller.key.ID, caller.key.Label)
	switch {
	case err != nil:
		s.writeExceptionProblem(w, err)
	case !found:
		notFound()
	case !own:
		writeProblem(w, http.StatusConflict, contract.CodeNotOwn, "The operator set this exception. This API removes only what was set through it.")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *IntegrationAPIService) suggestException(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	row := s.ownEvent(r.Context(), session, r.PathValue("event"))
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "No such event for this website.")
		return
	}
	ev := s.event(session, row, true)
	out := exceptionSuggestion{
		EventID: ev.ID,
		Path:    ev.Path,
		Rules:   []string{},
	}
	hasLocal := false
	hasNonCRS := false
	seenRule := map[string]bool{}
	for _, m := range ev.Matches {
		rid := strings.TrimSpace(m.ID)
		if rid == "" {
			continue
		}
		switch {
		case m.Exception == "yes" && strings.HasPrefix(rid, "9") && len(rid) == 6:
			if !seenRule[rid] && len(out.Rules) < 16 {
				seenRule[rid] = true
				out.Rules = append(out.Rules, rid)
			}
		case m.Repository == "local" || strings.HasPrefix(rid, "local:") || strings.HasPrefix(rid, "100"):
			hasLocal = true
		default:
			hasNonCRS = true
		}
	}
	switch {
	case len(out.Rules) > 0:
		out.Eligible = true
		// Events record the match location, not the named parameter; portals
		// pass the suggested rules + path and let the user name the field.
		out.Reason = "no_named_field"
	case hasLocal:
		out.Reason = "local_rule"
	case hasNonCRS || len(ev.Matches) == 0:
		out.Reason = "not_crs"
	}
	writeJSON(w, out)
}

func toException(x contractapi.RuleException) Exception {
	out := Exception{Key: x.Key, Path: x.Path, Target: x.Target, Repository: x.Repository, Rules: x.Rules, SetBy: "operator", Created: x.Created}
	if out.Rules == nil {
		out.Rules = []string{}
	}
	if x.SetBy == contractapi.SetByIntegration {
		out.SetBy, out.Removable, out.Reason = "portal", true, sanitize(x.Reason, contractapi.MaxReason)
	}
	return out
}

func (s *IntegrationAPIService) refuseWithoutExceptions(w http.ResponseWriter) bool {
	if s.exceptions == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "This gateway runs no rules a website could except from.")
		return true
	}
	return false
}

func (s *IntegrationAPIService) writeExceptionProblem(w http.ResponseWriter, err error) {
	var ref *modules.ErrExceptionRefused
	if errors.As(err, &ref) {
		detail := ref.Detail
		// The texts of the app name operations of the agent API.
		switch ref.Code {
		case "not_found":
			detail = "The website of this session is gone."
		case contractapi.CodeUnknownRule:
			detail = "A named rule does not run on this gateway. Take the rule of an event (getEvent, matches)."
		}
		writeProblem(w, ref.Status, ref.Code, detail)
		return
	}
	if s.log != nil {
		s.log.Warn("integration API: exception not stored", "err", err)
	}
	writeProblem(w, http.StatusInternalServerError, "internal", "The exception could not be stored. Nothing changed.")
}

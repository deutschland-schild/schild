package impl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

func (s *AgentAPIService) listExceptions(w http.ResponseWriter, r *http.Request) {
	if s.exceptions.List == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Rule exceptions are not available on this gateway.")
		return
	}
	writeJSON(w, contractapi.ExceptionList{Items: s.exceptions.List(r.Context()), Max: contractapi.MaxExceptions})
}

func (s *AgentAPIService) createException(w http.ResponseWriter, r *http.Request) {
	call := s.exceptionWriter(w, r, contractapi.OpCreateException)
	if call == nil {
		return
	}
	var req contractapi.ExceptionRequest
	if !readExceptionBody(w, r, &req) {
		return
	}
	if req.Repository == "local" {
		writeProblem(w, http.StatusConflict, contractapi.CodeNotSupported, "Local rules get no exception: they are the operator's own file in rules.d.")
		return
	}
	if !contractapi.ValidException(req) || !validReason(req.Reason) {
		writeProblem(w, http.StatusBadRequest, "invalid", fmt.Sprintf("Name website, path, target (ARGS:name, REQUEST_COOKIES:name or REQUEST_HEADERS:name, no whole collection), repository crs or crowdsec, 1 to %d of its rule ids (CRS detection rules 910000 to 948999, crowdsec base ids) and a reason.", contractapi.MaxExceptionRules))
		return
	}
	req.Reason = contractapi.Sanitize(req.Reason, contractapi.MaxReason)
	exception, err := s.exceptions.Create(r.Context(), req, call.token.ID, call.token.Label)
	if err != nil {
		refuseException(w, err)
		return
	}
	writeJSON(w, exception)
}

// noExceptionKey answers a call that names no id of an exception: a number,
// as an exception was addressed before ADR-0006, or anything else.
const noExceptionKey = "No exception with this id. The id of an exception is 64 hex digits (field id of listAgentExceptions), not the number of its rule (rule_number)."

func (s *AgentAPIService) removeException(w http.ResponseWriter, r *http.Request) {
	call := s.exceptionWriter(w, r, contractapi.OpRemoveException)
	if call == nil {
		return
	}
	key := r.PathValue("id")
	if !contractapi.ValidExceptionKey(key) {
		writeProblem(w, http.StatusNotFound, "not_found", noExceptionKey)
		return
	}
	var req contractapi.ExceptionRemoveRequest
	if !readExceptionBody(w, r, &req) {
		return
	}
	if !validReason(req.Reason) {
		writeProblem(w, http.StatusBadRequest, "invalid", "The reason has at most 300 characters and no control characters.")
		return
	}
	if !contractapi.ValidRuleList(req.Rules) {
		writeProblem(w, http.StatusBadRequest, "invalid", fmt.Sprintf("rules names 1 to %d rule ids of the exception, each once; leave it out to remove the whole exception.", contractapi.MaxExceptionRules))
		return
	}
	ok, err := s.exceptions.Remove(r.Context(), key, req.Rules, contractapi.Sanitize(req.Reason, contractapi.MaxReason), call.token.ID, call.token.Label)
	if err != nil {
		refuseException(w, err)
		return
	}
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", "No exception with this id, or it does not hold these rules (see listAgentExceptions).")
		return
	}
	writeJSON(w, contractapi.ExceptionList{Items: s.exceptions.List(r.Context()), Max: contractapi.MaxExceptions})
}

// exceptionWriter checks the scope and returns the token of a write.
func (s *AgentAPIService) exceptionWriter(w http.ResponseWriter, r *http.Request, op string) *agentCall {
	call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
	if call == nil {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return nil
	}
	if !contractapi.AllowsWrite(call.token.Scope, op) {
		writeProblem(w, http.StatusForbidden, contractapi.CodeScopeRequired, "This token may not set exceptions. Create one on the host: schild token add --scope exceptions:write --expires 90d --label NAME")
		return nil
	}
	if s.exceptions.List == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Rule exceptions are not available on this gateway.")
		return nil
	}
	return call
}

func readExceptionBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, contractapi.MaxExceptionBody+1))
	if err != nil || len(body) > contractapi.MaxExceptionBody || r.Header.Get("Content-Type") != "application/json" {
		writeProblem(w, http.StatusBadRequest, "invalid", "Send application/json, at most 2 KiB.")
		return false
	}
	if json.Unmarshal(body, v) != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", "The body is not valid JSON of this operation.")
		return false
	}
	return true
}

func refuseException(w http.ResponseWriter, err error) {
	var ref *modules.ErrExceptionRefused
	if errors.As(err, &ref) {
		writeProblem(w, ref.Status, ref.Code, ref.Detail)
		return
	}
	writeProblem(w, http.StatusInternalServerError, "internal", "The exception could not be stored. Nothing changed.")
}

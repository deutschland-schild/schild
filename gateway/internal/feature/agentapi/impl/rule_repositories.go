package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The rule repositories and their rules (ADR-0004): the same service and shapes
// as the dashboard's, with bearer tokens instead of a session. Every write
// checks its scope itself, so a refusal is in the call log.

// maxWriteBody bounds the body of a rule write.
const maxWriteBody = 1 << 10

func (s *AgentAPIService) listRepositories(w http.ResponseWriter, _ *http.Request) {
	if s.refuseWithoutRepositories(w) {
		return
	}
	writeJSON(w, s.RuleRepositories.Repositories())
}

// repositoryOf is the repository in the path of a request. One that does not exist is none,
// which no lookup finds: the answer is the 404 of ruleset.ErrNotFound.
func repositoryOf(r *http.Request) rules.Repository {
	repository, _ := rules.ParseRepository(r.PathValue("repository"))
	return repository
}

func (s *AgentAPIService) getRepository(w http.ResponseWriter, r *http.Request) {
	if s.refuseWithoutRepositories(w) {
		return
	}
	v, err := s.RuleRepositories.Repository(repositoryOf(r))
	if err != nil {
		writeRuleProblem(w, err)
		return
	}
	writeJSON(w, v)
}

func (s *AgentAPIService) updateRepository(w http.ResponseWriter, r *http.Request) {
	a, ok := s.ruleWriter(w, r, contractapi.OpUpdateRuleRepository)
	if !ok {
		return
	}
	var p ruleset.RepositoryPatch
	if !readWriteBody(w, r, &p) {
		return
	}
	state, reset, ok := p.Check()
	if !ok {
		writeProblem(w, http.StatusBadRequest, "invalid", `The body must be {"state": "off|detect|block"} or {"reset_state": true}.`)
		return
	}
	v, err := s.RuleRepositories.SetState(r.Context(), repositoryOf(r), state, reset, a)
	if err != nil {
		writeRuleProblem(w, err)
		return
	}
	writeJSON(w, v)
}

func (s *AgentAPIService) syncRepository(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.ruleWriter(w, r, contractapi.OpSyncRuleRepository); !ok {
		return
	}
	s.changeRuleFiles(w, r, "rule_repository.sync", func(ctx context.Context, id rules.Repository) (bool, error) {
		res, err := s.RuleRepositories.Sync(ctx, id)
		// The source holds what runs: nothing changed, no entry.
		return !res.Unchanged, err
	})
}

func (s *AgentAPIService) resetRepository(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.ruleWriter(w, r, contractapi.OpResetRuleRepository); !ok {
		return
	}
	s.changeRuleFiles(w, r, "rule_repository.reset", func(ctx context.Context, id rules.Repository) (bool, error) {
		return true, s.RuleRepositories.Reset(ctx, id)
	})
}

// changeRuleFiles runs a change of the rules a repository loads (sync, reset).
// The rules are files, not rows of schild.db: the entry is written after
// the change and before the answer.
func (s *AgentAPIService) changeRuleFiles(w http.ResponseWriter, r *http.Request, action string, change func(ctx context.Context, id rules.Repository) (changed bool, err error)) {
	id := repositoryOf(r)
	before, _ := s.RuleRepositories.Repository(id)
	changed, err := change(r.Context(), id)
	if err != nil {
		writeRuleProblem(w, err)
		return
	}
	if changed {
		after, _ := s.RuleRepositories.Repository(id)
		e := entryOf(r, action)
		e.Subject, e.Before, e.After = id.String(), ruleSetState(before), ruleSetState(after)
		if !s.auditWritten(w, s.auditLog.Write(r.Context(), e)) {
			return
		}
	}
	s.getRepository(w, r)
}

func ruleSetState(v ruleset.RepositoryView) map[string]any {
	m := map[string]any{"rules_loaded": v.Counts.Rules}
	if v.Crowdsec != nil {
		m["set"] = v.Crowdsec.SetSource
	}
	return m
}

func (s *AgentAPIService) listRules(w http.ResponseWriter, r *http.Request) {
	if s.refuseWithoutRepositories(w) {
		return
	}
	q := r.URL.Query()
	repository, err := rules.ParseRepository(q.Get("repository"))
	f := ruleset.Filter{Repository: repository, Status: q.Get("status")}
	if err != nil && q.Get("repository") != "" || f.Status != "" && !validStatus(f.Status) {
		writeProblem(w, http.StatusBadRequest, "invalid", "repository is crs, crowdsec or local; status is active, settling or disabled.")
		return
	}
	limit := contractapi.MaxRows
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > contractapi.MaxRows {
			writeProblem(w, http.StatusBadRequest, "invalid", "limit is 1 to 200.")
			return
		}
		limit = n
	} else {
		limit = 50
	}
	page, err := ruleset.Page(s.RuleRepositories.Rules(f), q.Get("cursor"), limit)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", "The cursor is not one of this list.")
		return
	}
	for i := range page.Items {
		page.Items[i] = sanitizeRule(page.Items[i])
	}
	writeJSON(w, page)
}

func validStatus(s string) bool {
	for _, x := range rules.Statuses {
		if x == s {
			return true
		}
	}
	return false
}

func (s *AgentAPIService) getRule(w http.ResponseWriter, r *http.Request) {
	if s.refuseWithoutRepositories(w) {
		return
	}
	d, err := s.RuleRepositories.Rule(repositoryOf(r), r.PathValue("rule"))
	if err != nil {
		writeRuleProblem(w, err)
		return
	}
	writeJSON(w, sanitizeDetail(d))
}

func (s *AgentAPIService) updateRule(w http.ResponseWriter, r *http.Request) {
	a, ok := s.ruleWriter(w, r, contractapi.OpUpdateRule)
	if !ok {
		return
	}
	var p ruleset.RulePatch
	if !readWriteBody(w, r, &p) {
		return
	}
	if p.Disabled == nil || len(p.Note) > ruleset.MaxNote {
		writeProblem(w, http.StatusBadRequest, "invalid", `The body is {"disabled": true|false, "note": "..."} with a note of at most 500 characters.`)
		return
	}
	// The registry stores the decision; its entry is written in the
	// transaction of that write.
	repo, rule, note := repositoryOf(r), r.PathValue("rule"), contractapi.Sanitize(p.Note, ruleset.MaxNote)
	ctx := s.auditLog.OnChange(r.Context(), func(c store.Change, rec *audit_log.Rec) error {
		if c.Key != ruleset.RuleDecisionKey(repo.String(), rule, ruleset.DecisionDisabled) {
			return nil
		}
		e := entryOf(r, "rule.set")
		e.Subject, e.Reason, e.IfChanged = repo.String()+"/"+rule, note, true
		e.Before, e.After = map[string]any{"disabled": c.Old != nil}, map[string]any{"disabled": c.New != nil}
		rec.Add(e)
		return nil
	})
	d, err := s.RuleRepositories.SetDisabled(ctx, repo, rule, *p.Disabled, note, a)
	if err != nil {
		writeRuleProblem(w, err)
		return
	}
	writeJSON(w, sanitizeDetail(d))
}

// ruleWriter checks the scope of a rule write and returns its actor.
func (s *AgentAPIService) ruleWriter(w http.ResponseWriter, r *http.Request, op string) (ruleset.Actor, bool) {
	call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
	if call == nil {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return ruleset.Actor{}, false
	}
	if !contractapi.AllowsWrite(call.token.Scope, op) {
		need := contractapi.WriteOperations[op]
		writeProblem(w, http.StatusForbidden, contractapi.CodeScopeRequired, "This token may not do this. Create one on the host: schild token add --scope "+need+" --expires 90d --label NAME")
		return ruleset.Actor{}, false
	}
	if s.refuseWithoutRepositories(w) {
		return ruleset.Actor{}, false
	}
	return call.asActor(), true
}

func (s *AgentAPIService) refuseWithoutRepositories(w http.ResponseWriter) bool {
	if s.RuleRepositories == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "The rule repositories are not available on this gateway.")
		return true
	}
	return false
}

// writeRuleProblem answers an error of the rule service with its problem code.
func writeRuleProblem(w http.ResponseWriter, err error) {
	var se *ruleset.SyncError
	switch {
	case errors.Is(err, ruleset.ErrNotFound):
		writeProblem(w, http.StatusNotFound, "not_found", "No such rule repository or rule, see listAgentRuleRepositories and listAgentRules.")
	case errors.Is(err, ruleset.ErrNotSupported):
		writeProblem(w, http.StatusConflict, "not_supported", "This repository has no such operation: crs has no sync, only crowdsec has a reset.")
	case errors.Is(err, ruleset.ErrSetInConfig):
		writeProblem(w, http.StatusConflict, "config_limit", "This value is set in the Caddyfile (module waf) and can only be changed there.")
	case errors.Is(err, ruleset.ErrConfigLimit):
		writeProblem(w, http.StatusConflict, "config_limit", "This rule is disabled in the configuration (disabled_rules of the module waf) and can only be enabled there.")
	case errors.Is(err, ruleset.ErrNoSnapshot):
		writeProblem(w, http.StatusConflict, "no_snapshot", "This image ships no crowdsec rules to go back to.")
	case errors.As(err, &se):
		writeProblem(w, http.StatusConflict, "sync_refused", "The rules did not load, the running rules stay: "+se.Code+": "+se.Err.Error())
	case errors.Is(err, ruleset.ErrInvalid):
		writeProblem(w, http.StatusBadRequest, "invalid", "The state is off, detect or block.")
	case errors.Is(err, ruleset.ErrBusy):
		w.Header().Set("Retry-After", "2")
		writeProblem(w, http.StatusServiceUnavailable, "busy", "Other rule changes kept running; try again.")
	default:
		writeProblem(w, http.StatusInternalServerError, "internal", "That did not work. The running rules stay.")
	}
}

// readWriteBody reads a JSON body of at most 1 KiB, strict. An empty body
// is an empty object.
func readWriteBody(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	body, rerr := io.ReadAll(io.LimitReader(r.Body, maxWriteBody+1))
	if rerr != nil || len(body) > maxWriteBody {
		writeProblem(w, http.StatusBadRequest, "invalid", "The body is limited to 1 KiB.")
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		body = []byte("{}")
	} else if err != nil || mt != "application/json" {
		writeProblem(w, http.StatusBadRequest, "invalid", "Content-Type must be application/json.")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", "The body is not valid JSON of this operation.")
		return false
	}
	return true
}

// sanitizeRule cleans the text of a rule an agent reads.
func sanitizeRule(x ruleset.Rule) ruleset.Rule {
	x.Msg = contractapi.Sanitize(x.Msg, contractapi.MaxRuleMsg)
	if x.Crowdsec != nil {
		v := *x.Crowdsec
		v.Label, v.Description = contractapi.Sanitize(v.Label, 128), contractapi.Sanitize(v.Description, 512)
		x.Crowdsec = &v
	}
	return x
}

func sanitizeDetail(d ruleset.RuleDetail) ruleset.RuleDetail {
	d.Rule = sanitizeRule(d.Rule)
	d.SecLang = contractapi.Sanitize(d.SecLang, 65536)
	for i := range d.Decisions {
		d.Decisions[i].Note = contractapi.Sanitize(d.Decisions[i].Note, ruleset.MaxNote)
	}
	return d
}

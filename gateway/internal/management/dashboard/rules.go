package dashboard

import (
	"context"
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf_crowdsec"
)

// ---------------------------------------------------------------- rules

// The rule repositories and their rules (ADR-0004): the same service as the agent
// API, with session and CSRF token, no password on any change.

func (s *Server) reposOff(w http.ResponseWriter) bool {
	if s.Repos == nil {
		problem(w, http.StatusNotFound, "not_found", "Die Regelquellen gibt es hier nicht.", nil)
		return true
	}
	return false
}

func (s *Server) actor() ruleset.Actor { return ruleset.Actor{Kind: rules.ByDashboard} }

// ruleProblem answers an error of the rule service.
func ruleProblem(w http.ResponseWriter, err error) {
	var se *ruleset.SyncError
	switch {
	case errors.Is(err, ruleset.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found", "Diese Regelquelle oder Regel ist hier nicht bekannt.", nil)
	case errors.Is(err, ruleset.ErrNotSupported):
		problem(w, http.StatusConflict, "not_supported", "Das geht bei dieser Regelquelle nicht.", nil)
	case errors.Is(err, ruleset.ErrConfigLimit):
		problem(w, http.StatusConflict, "config_limit", "Diese Regel ist in schild.yaml ausgeschaltet und lässt sich nur dort wieder einschalten.", nil)
	case errors.Is(err, waf_crowdsec.ErrNoSnapshot):
		problem(w, http.StatusConflict, "no_snapshot", "Dieses Image bringt keine Regeln mit, zu denen du zurück kannst.", nil)
	case errors.As(err, &se):
		problem(w, http.StatusConflict, "sync_refused", "Die Regeln wurden nicht geladen, die laufenden bleiben: "+se.Err.Error(), nil)
	case errors.Is(err, ruleset.ErrInvalid):
		invalid(w, "Gib entweder einen Zustand an oder setz ihn zurück.", FieldError{Pointer: "/state", Detail: "off, detect oder block"})
	case errors.Is(err, ruleset.ErrBusy):
		problem(w, http.StatusServiceUnavailable, "busy", "Gerade laufen andere Regeländerungen. Versuch es gleich noch einmal.", nil)
	default:
		problem(w, http.StatusInternalServerError, "internal", "Das hat nicht geklappt. Die laufenden Regeln bleiben.", nil)
	}
}

func (s *Server) listRuleRepositories(w http.ResponseWriter, _ *http.Request) {
	if s.reposOff(w) {
		return
	}
	writeJSON(w, 200, s.Repos.Repositories())
}

func (s *Server) getRuleRepository(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	v, err := s.Repos.Repository(r.PathValue("repository"))
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) updateRuleRepository(w http.ResponseWriter, r *http.Request) {
	var p ruleset.RepositoryPatch
	if !decode(w, r, &p) || s.reposOff(w) {
		return
	}
	state, reset, ok := p.Check()
	if !ok {
		invalid(w, "Gib entweder einen Zustand an oder setz ihn zurück.", FieldError{Pointer: "/state", Detail: "off, detect oder block"})
		return
	}
	v, err := s.Repos.SetState(r.Context(), r.PathValue("repository"), state, reset, s.actor())
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, v)
}

// updateRuleRepositorySettings sets the paranoia level and the blocking
// threshold of the CRS (FEAT-02).
func (s *Server) updateRuleRepositorySettings(w http.ResponseWriter, r *http.Request) {
	var p ruleset.SettingsPatch
	if !decode(w, r, &p) || s.reposOff(w) {
		return
	}
	set, field := p.Check()
	if field != "" {
		detail := "eine ganze Zahl von 1 bis 4"
		if field == "inbound_anomaly_threshold" {
			detail = "eine ganze Zahl von 1 bis 100"
		}
		invalid(w, "Dieser Wert liegt außerhalb dessen, was Schild annimmt.", FieldError{Pointer: "/" + field, Detail: detail})
		return
	}
	v, err := s.Repos.SetCRSSettings(r.Context(), r.PathValue("repository"), set)
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) syncRuleRepository(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	s.ruleFiles(w, r, "rule_repository.sync", "syncRuleRepository", func(ctx context.Context, id string) (bool, error) {
		res, err := s.Repos.Sync(ctx, id)
		// The source holds what runs: nothing changed, no entry.
		return !res.Unchanged, err
	})
}

func (s *Server) resetRuleRepository(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	s.ruleFiles(w, r, "rule_repository.reset", "resetRuleRepository", func(ctx context.Context, id string) (bool, error) {
		return true, s.Repos.Reset(ctx, id)
	})
}

// ruleFiles runs a change of the rules a repository loads (sync, reset).
// The rules are files, not rows of schild.db: the entry is written after
// the change and before the answer (contracts/audit.md section 4).
func (s *Server) ruleFiles(w http.ResponseWriter, r *http.Request, action, operation string, change func(ctx context.Context, id string) (changed bool, err error)) {
	id := r.PathValue("repository")
	before, _ := s.Repos.Repository(id)
	changed, err := change(r.Context(), id)
	if err != nil {
		ruleProblem(w, err)
		return
	}
	after, err := s.Repos.Repository(id)
	if err != nil {
		ruleProblem(w, err)
		return
	}
	if changed {
		// A new set is a change also when it has the same name and as many
		// rules as before: the entry then stands without a difference.
		en := s.entry(r, action, operation)
		en.Subject, en.Before, en.After = id, RuleSetState(before), RuleSetState(after)
		if !s.written(w, s.Audit.Write(r.Context(), en)) {
			return
		}
	}
	writeJSON(w, 200, after)
}

// RuleSetState is what rule_repository.sync and rule_repository.reset record
// of a repository: the set it runs and how many rules that set loaded.
func RuleSetState(v ruleset.RepositoryView) map[string]any {
	m := map[string]any{"rules_loaded": v.Counts.Rules}
	if v.Crowdsec != nil {
		m["set"] = v.Crowdsec.SetSource
	}
	return m
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	repo := q.enum("repository", rules.Repositories...)
	status := q.enum("status", rules.Statuses...)
	limit := q.limit()
	if q.failed(w) || s.reposOff(w) {
		return
	}
	page, err := ruleset.Page(s.Repos.Rules(ruleset.Filter{Repository: repo, Status: status}), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		invalid(w, "Ungültige Anfrage.", FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		return
	}
	writeJSON(w, 200, page)
}

func (s *Server) getRule(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	d, err := s.Repos.Rule(r.PathValue("repository"), r.PathValue("rule"))
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, d)
}

func (s *Server) updateRule(w http.ResponseWriter, r *http.Request) {
	var p ruleset.RulePatch
	if !decode(w, r, &p) || s.reposOff(w) {
		return
	}
	if p.Disabled == nil {
		invalid(w, "Sag, ob die Regel aus oder an sein soll.", FieldError{Pointer: "/disabled", Detail: "fehlt"})
		return
	}
	if len(p.Note) > ruleset.MaxNote {
		invalid(w, "Die Notiz ist zu lang.", FieldError{Pointer: "/note", Detail: "höchstens 500 Zeichen"})
		return
	}
	// The registry stores the decision; its entry is written in the
	// transaction of that write.
	repo, rule := r.PathValue("repository"), r.PathValue("rule")
	ctx := s.Audit.OnChange(r.Context(), func(c store.Change, rec *auditlog.Rec) error {
		if c.Key != store.RuleDecisionKey(repo, rule, store.DecisionDisabled) {
			return nil
		}
		en := s.entry(r, "rule.set", "updateRule")
		en.Subject, en.Reason, en.IfChanged = repo+"/"+rule, p.Note, true
		en.Before, en.After = map[string]any{"disabled": c.Old != nil}, map[string]any{"disabled": c.New != nil}
		rec.Add(en)
		return nil
	})
	d, err := s.Repos.SetDisabled(ctx, repo, rule, *p.Disabled, p.Note, s.actor())
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, d)
}

// ---------------------------------------------------------------- settings

func (s *Server) settingsView() Settings {
	c := s.Config()
	return Settings{Profile: c.Profile,
		Retention: SettingsRetention{RawIPDays: c.Retention.RawIPDays, EventsDays: c.Retention.EventsDays, MaxSizeMB: c.Retention.MaxSizeMB, SummariesDays: c.Retention.SummariesDays}}
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsView())
}

func (s *Server) patchSettings(w http.ResponseWriter, r *http.Request) {
	var p SettingsPatch
	if !decode(w, r, &p) {
		return
	}
	ctx := s.origin(r, "updateSettings")
	if _, err := s.Apply(ctx, p); err != nil {
		invalid(w, "Diese Einstellung ist nicht möglich: "+err.Error())
		return
	}
	writeJSON(w, 200, s.settingsView())
}

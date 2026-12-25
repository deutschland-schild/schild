package impl

import (
	"context"
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// The rule repositories and their rules (ADR-0004): the same service as the agent
// API, with session and CSRF token, no password on any change.

func (s *DashboardService) reposOff(w http.ResponseWriter) bool {
	if s.RuleRepositories == nil {
		problem(w, http.StatusNotFound, "not_found", "Die Regelquellen gibt es hier nicht.", nil)
		return true
	}
	return false
}

func (s *DashboardService) ruleChangeActor() ruleset.Actor {
	return ruleset.Actor{Kind: author.Dashboard}
}

// ruleProblem answers an error of the rule service.
func ruleProblem(w http.ResponseWriter, err error) {
	var se *ruleset.SyncError
	switch {
	case errors.Is(err, ruleset.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found", "Diese Regelquelle oder Regel ist hier nicht bekannt.", nil)
	case errors.Is(err, ruleset.ErrNotSupported):
		problem(w, http.StatusConflict, "not_supported", "Das geht bei dieser Regelquelle nicht.", nil)
	case errors.Is(err, ruleset.ErrSetInConfig):
		problem(w, http.StatusConflict, "config_limit", "Dieser Wert steht im Caddyfile (Modul waf) und lässt sich nur dort ändern.", nil)
	case errors.Is(err, ruleset.ErrConfigLimit):
		problem(w, http.StatusConflict, "config_limit", "Diese Regel ist in der Konfiguration ausgeschaltet (disabled_rules beim Modul waf) und lässt sich nur dort wieder einschalten.", nil)
	case errors.Is(err, ruleset.ErrNoSnapshot):
		problem(w, http.StatusConflict, "no_snapshot", "Dieses Image bringt keine Regeln mit, zu denen du zurück kannst.", nil)
	case errors.As(err, &se):
		problem(w, http.StatusConflict, "sync_refused", "Die Regeln wurden nicht geladen, die laufenden bleiben: "+se.Err.Error(), nil)
	case errors.Is(err, ruleset.ErrInvalid):
		invalid(w, "Gib entweder einen Zustand an oder setz ihn zurück.", dashboard.FieldError{Pointer: "/state", Detail: "off, detect oder block"})
	case errors.Is(err, ruleset.ErrBusy):
		problem(w, http.StatusServiceUnavailable, "busy", "Gerade laufen andere Regeländerungen. Versuch es gleich noch einmal.", nil)
	default:
		problem(w, http.StatusInternalServerError, "internal", "Das hat nicht geklappt. Die laufenden Regeln bleiben.", nil)
	}
}

func (s *DashboardService) listRuleRepositories(w http.ResponseWriter, _ *http.Request) {
	if s.reposOff(w) {
		return
	}
	writeJSON(w, 200, s.RuleRepositories.Repositories())
}

// repositoryOf is the repository in the path of a request. One that does not exist is none,
// which no lookup finds: the answer is the 404 of ruleset.ErrNotFound.
func repositoryOf(r *http.Request) rules.Repository {
	repository, _ := rules.ParseRepository(r.PathValue("repository"))
	return repository
}

func (s *DashboardService) getRuleRepository(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	v, err := s.RuleRepositories.Repository(repositoryOf(r))
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *DashboardService) updateRuleRepository(w http.ResponseWriter, r *http.Request) {
	var p ruleset.RepositoryPatch
	if !decode(w, r, &p) || s.reposOff(w) {
		return
	}
	state, reset, ok := p.Check()
	if !ok {
		invalid(w, "Gib entweder einen Zustand an oder setz ihn zurück.", dashboard.FieldError{Pointer: "/state", Detail: "off, detect oder block"})
		return
	}
	v, err := s.RuleRepositories.SetState(r.Context(), repositoryOf(r), state, reset, s.ruleChangeActor())
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, v)
}

// updateRuleRepositorySettings sets the paranoia level and the blocking
// threshold of the CRS (FEAT-02).
func (s *DashboardService) updateRuleRepositorySettings(w http.ResponseWriter, r *http.Request) {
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
		invalid(w, "Dieser Wert liegt außerhalb dessen, was Schild annimmt.", dashboard.FieldError{Pointer: "/" + field, Detail: detail})
		return
	}
	v, err := s.RuleRepositories.SetCRSSettings(r.Context(), repositoryOf(r), set)
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *DashboardService) syncRuleRepository(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	s.ruleFiles(w, r, "rule_repository.sync", "syncRuleRepository", func(ctx context.Context, id rules.Repository) (bool, error) {
		res, err := s.RuleRepositories.Sync(ctx, id)
		// The source holds what runs: nothing changed, no entry.
		return !res.Unchanged, err
	})
}

func (s *DashboardService) resetRuleRepository(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	s.ruleFiles(w, r, "rule_repository.reset", "resetRuleRepository", func(ctx context.Context, id rules.Repository) (bool, error) {
		return true, s.RuleRepositories.Reset(ctx, id)
	})
}

// ruleFiles runs a change of the rules a repository loads (sync, reset).
// The rules are files, not rows of schild.db: the entry is written after
// the change and before the answer (contracts/audit.md section 4).
func (s *DashboardService) ruleFiles(w http.ResponseWriter, r *http.Request, action, operation string, change func(ctx context.Context, id rules.Repository) (changed bool, err error)) {
	id := repositoryOf(r)
	before, _ := s.RuleRepositories.Repository(id)
	changed, err := change(r.Context(), id)
	if err != nil {
		ruleProblem(w, err)
		return
	}
	after, err := s.RuleRepositories.Repository(id)
	if err != nil {
		ruleProblem(w, err)
		return
	}
	if changed {
		// A new set is a change also when it has the same name and as many
		// rules as before: the entry then stands without a difference.
		en := s.newAuditEntry(r, action, operation)
		en.Subject, en.Before, en.After = id.String(), before.AuditState(), after.AuditState()
		if !s.auditEntryWritten(w, s.audit.Write(r.Context(), en)) {
			return
		}
	}
	writeJSON(w, 200, after)
}

func (s *DashboardService) listRules(w http.ResponseWriter, r *http.Request) {
	q := &query{r: r}
	repo, _ := rules.ParseRepository(q.enum("repository", "crs", "crowdsec", "local")) // none: every one
	status := enumOf(q, "status", rules.Statuses)
	limit := q.limit()
	if q.failed(w) || s.reposOff(w) {
		return
	}
	page, err := ruleset.Page(s.RuleRepositories.Rules(ruleset.Filter{Repository: repo, Status: status}), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		invalid(w, "Ungültige Anfrage.", dashboard.FieldError{Pointer: "#/query/cursor", Detail: "ungültig"})
		return
	}
	writeJSON(w, 200, page)
}

func (s *DashboardService) getRule(w http.ResponseWriter, r *http.Request) {
	if s.reposOff(w) {
		return
	}
	d, err := s.RuleRepositories.Rule(repositoryOf(r), r.PathValue("rule"))
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, d)
}

func (s *DashboardService) updateRule(w http.ResponseWriter, r *http.Request) {
	var p ruleset.RulePatch
	if !decode(w, r, &p) || s.reposOff(w) {
		return
	}
	if p.Disabled == nil {
		invalid(w, "Sag, ob die Regel aus oder an sein soll.", dashboard.FieldError{Pointer: "/disabled", Detail: "fehlt"})
		return
	}
	if len(p.Note) > ruleset.MaxNote {
		invalid(w, "Die Notiz ist zu lang.", dashboard.FieldError{Pointer: "/note", Detail: "höchstens 500 Zeichen"})
		return
	}
	// The registry stores the decision; its entry is written in the
	// transaction of that write.
	repo, rule := repositoryOf(r), r.PathValue("rule")
	ctx := s.audit.OnChange(r.Context(), func(c store.Change, rec *audit_log.Rec) error {
		if c.Key != ruleset.RuleDecisionKey(repo.String(), rule, ruleset.DecisionDisabled) {
			return nil
		}
		en := s.newAuditEntry(r, "rule.set", "updateRule")
		en.Subject, en.Reason, en.IfChanged = repo.String()+"/"+rule, p.Note, true
		en.Before, en.After = map[string]any{"disabled": c.Old != nil}, map[string]any{"disabled": c.New != nil}
		rec.Add(en)
		return nil
	})
	d, err := s.RuleRepositories.SetDisabled(ctx, repo, rule, *p.Disabled, p.Note, s.ruleChangeActor())
	if err != nil {
		ruleProblem(w, err)
		return
	}
	writeJSON(w, 200, d)
}

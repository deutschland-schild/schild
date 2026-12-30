package internal

import (
	"context"
	"fmt"
	"reflect"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

var (
	// syncOperation loads what the source of a rule repository has now (local: rules.d,
	// crowdsec: the hub) and swaps the WAF without a restart.
	syncOperation = host_commands.Operation[repositoryRequest, repositoryAnswer]{Op: "rules_sync", Audit: "rules sync"}
	// resetOperation goes back to the rules of the image (crowdsec only).
	resetOperation = host_commands.Operation[repositoryRequest, repositoryAnswer]{Op: "rules_reset", Audit: "rules reset"}
)

type repositoryRequest struct {
	Repository string `json:"repository"`
}

type repositoryAnswer struct {
	RulesLoaded int    `json:"rules_loaded"`
	SetSource   string `json:"set_source,omitempty"` // of a reset
	// Unchanged: the source holds what runs, nothing was built.
	Unchanged bool `json:"unchanged,omitempty"`
	// NotInAuditLog says why the entry of the change is missing. The change was made: the
	// rules that run are no part of schild.db, so the two cannot be one transaction.
	NotInAuditLog string `json:"not_in_audit_log,omitempty"`
}

// HostCommands are `schild rules sync` and `schild rules reset`.
func (s *WAFService) HostCommands() []host_commands.Command {
	return []host_commands.Command{syncOperation.AnsweredBy(s.syncRules), resetOperation.AnsweredBy(s.resetRules)}
}

// syncRules is `schild rules sync` on the control path.
func (s *WAFService) syncRules(ctx context.Context, req repositoryRequest) (repositoryAnswer, error) {
	repository, err := rules.ParseRepository(req.Repository)
	if err != nil {
		return repositoryAnswer{}, err
	}
	o, _ := audit_log.OriginOf(ctx) // the command and the host account
	before := s.ruleSetOf(repository)
	res, err := s.Sync(ctx, repository)
	if err != nil {
		return repositoryAnswer{}, err
	}
	answer := repositoryAnswer{RulesLoaded: res.Rules, Unchanged: res.Unchanged}
	if res.Unchanged {
		// The source holds what runs: nothing changed, no entry.
		return answer, nil
	}
	// A sync that built a new set is a change also when the set has the
	// same name and as many rules as before: then the entry stands
	// without a difference, where the log would leave it out otherwise.
	e := audit_log.AuditEntry{Action: "rule_repository.sync", Operation: o.Operation, Actor: o.Actor, Subject: repository.String()}
	if after := s.ruleSetOf(repository); !reflect.DeepEqual(before, after) {
		e.Before, e.After = before, after
	}
	answer.NotInAuditLog = s.writeAfterChange(ctx, e)
	return answer, nil
}

// resetRules is `schild rules reset` on the control path.
func (s *WAFService) resetRules(ctx context.Context, req repositoryRequest) (repositoryAnswer, error) {
	repository, err := rules.ParseRepository(req.Repository)
	if err != nil {
		return repositoryAnswer{}, err
	}
	o, _ := audit_log.OriginOf(ctx) // the command and the host account
	before := s.ruleSetOf(repository)
	if err := s.Reset(ctx, repository); err != nil {
		s.core.Log.Error("rule repository reset failed", "repository", repository, "err", err)
		return repositoryAnswer{}, fmt.Errorf("reset failed: %w", err)
	}
	v, _ := s.Repository(repository)
	answer := repositoryAnswer{RulesLoaded: v.Counts.Rules}
	if v.Crowdsec != nil {
		answer.SetSource = v.Crowdsec.SetSource
	}
	// The gateway ran the image's rules again and dropped the stored set:
	// the command has its entry also when the image's rules ran before.
	e := audit_log.AuditEntry{Action: "rule_repository.reset", Operation: o.Operation, Actor: o.Actor, Subject: repository.String()}
	if after := v.AuditState(); !reflect.DeepEqual(before, after) {
		e.Before, e.After = before, after
	}
	answer.NotInAuditLog = s.writeAfterChange(ctx, e)
	return answer, nil
}

// writeAfterChange writes the entry of a change that is made already and is no
// part of schild.db. It returns why the entry could not be written, "" when it was
// (contracts/audit.md section 4).
func (s *WAFService) writeAfterChange(ctx context.Context, e audit_log.AuditEntry) (notWritten string) {
	if err := s.audit.Write(ctx, e); err != nil {
		s.core.Log.Error("audit entry not written, the change stands", "action", e.Action, "operation", e.Operation, "err", err)
		return "the audit entry could not be written: " + err.Error()
	}
	return ""
}

var _ host_commands.ProvidesHostCommands = (*WAFService)(nil)

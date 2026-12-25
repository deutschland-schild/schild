package impl

import (
	"context"
	"reflect"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// HostCommands are `schild rules sync` and `schild rules reset`.
func (s *WAFService) HostCommands() []host_commands.Command {
	return []host_commands.Command{
		{Op: host_commands.OpRulesSync, Operation: "rules sync", Handler: s.syncRules},
		{Op: host_commands.OpRulesReset, Operation: "rules reset", Handler: s.resetRules},
	}
}

// syncRules is `schild rules sync` on the control path.
func (s *WAFService) syncRules(ctx context.Context, req host_commands.Request) host_commands.Response {
	repository, err := rules.ParseRepository(req.Repository)
	if err != nil {
		return host_commands.Response{Error: err.Error()}
	}
	o, _ := audit_log.OriginOf(ctx) // the command and the host account
	before := s.ruleSetOf(repository)
	res, err := s.Sync(ctx, repository)
	if err != nil {
		return host_commands.Response{Error: err.Error()}
	}
	resp := host_commands.Response{OK: true, RulesLoaded: res.Rules, Unchanged: res.Unchanged}
	if res.Unchanged {
		// The source holds what runs: nothing changed, no entry.
		return resp
	}
	// A sync that built a new set is a change also when the set has the
	// same name and as many rules as before: then the entry stands
	// without a difference, where the log would leave it out otherwise.
	e := audit_log.AuditEntry{Action: "rule_repository.sync", Operation: o.Operation, Actor: o.Actor, Subject: repository.String()}
	if after := s.ruleSetOf(repository); !reflect.DeepEqual(before, after) {
		e.Before, e.After = before, after
	}
	return s.auditStands(ctx, resp, e)
}

// resetRules is `schild rules reset` on the control path.
func (s *WAFService) resetRules(ctx context.Context, req host_commands.Request) host_commands.Response {
	repository, err := rules.ParseRepository(req.Repository)
	if err != nil {
		return host_commands.Response{Error: err.Error()}
	}
	o, _ := audit_log.OriginOf(ctx) // the command and the host account
	before := s.ruleSetOf(repository)
	if err := s.Reset(ctx, repository); err != nil {
		s.core.Log.Error("rule repository reset failed", "repository", repository, "err", err)
		return host_commands.Response{Error: "reset failed: " + err.Error()}
	}
	v, _ := s.Repository(repository)
	resp := host_commands.Response{OK: true, RulesLoaded: v.Counts.Rules}
	if v.Crowdsec != nil {
		resp.SetSource = v.Crowdsec.SetSource
	}
	// The gateway ran the image's rules again and dropped the stored set:
	// the command has its entry also when the image's rules ran before.
	e := audit_log.AuditEntry{Action: "rule_repository.reset", Operation: o.Operation, Actor: o.Actor, Subject: repository.String()}
	if after := v.AuditState(); !reflect.DeepEqual(before, after) {
		e.Before, e.After = before, after
	}
	return s.auditStands(ctx, resp, e)
}

// auditStands writes the entry of a change that is made already and is no
// part of schild.db. When the entry cannot be written the answer is an
// error that says the change stands (contracts/audit.md section 4).
func (s *WAFService) auditStands(ctx context.Context, resp host_commands.Response, e audit_log.AuditEntry) host_commands.Response {
	if err := s.audit.Write(ctx, e); err != nil {
		s.core.Log.Error("audit entry not written, the change stands", "action", e.Action, "operation", e.Operation, "err", err)
		resp.OK, resp.Stands, resp.Error = false, true, "the audit entry could not be written: "+err.Error()
	}
	return resp
}

var _ host_commands.ProvidesHostCommands = (*WAFService)(nil)

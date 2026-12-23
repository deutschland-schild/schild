package impl

import (
	"context"
	"fmt"
	"reflect"
	"strings"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// WAFService is the WAF of one config. The rules lie in the WAFState, which it shares
// with the configs before and after it:
//
//   - Start updates the crowdsec rules in the background, once for all configs
//   - Stop ends that with the last config
type WAFService struct {
	// dependencies
	settings config.WAFConfig
	*WAFState

	// state
	started bool
}

// NewWAFService refuses settings that are others than those the rules were built with.
//
// TEMPORARY: until the WAFState can build the rules anew for a config and give them back
// when it is refused.
func NewWAFService(settings config.WAFConfig, s *WAFState) (*WAFService, error) {
	if changed := s.ChangedSettings(settings); len(changed) > 0 {
		for i, key := range changed {
			changed[i] = "apps.schild.modules.waf." + key
		}
		return nil, fmt.Errorf("a reload cannot change %s yet: restart schild to apply it, or take the change back", strings.Join(changed, ", "))
	}
	return &WAFService{settings: settings, WAFState: s}, nil
}

func (s *WAFService) Start() {
	s.started = true
	s.UseConfig(s.settings) // whether a state is written out is all that can differ
	s.addRunningConfig()
}

// Stop also comes for a config that never started: it must not count that one.
func (s *WAFService) Stop() {
	if s.started {
		s.started = false
		s.removeRunningConfig()
	}
}

// SharedTables are the rules that were switched off, and why.
func (s *WAFService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassAccess, Name: "rule_decisions", Taken: s.core.ForWAF.ReloadShared}}
}

// SharedValues are what people changed of the settings, and who did.
func (s *WAFService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: waf.RuntimeConfigKey, Depth: 2, Take: s.takeRuntimeConfig}, {Key: waf.RuleOwnersKey, Depth: 1}}
}

// takeRuntimeConfig takes the settings of the group. States and settings of the CRS need
// the rules built again.
func (s *WAFService) takeRuntimeConfig(ctx context.Context, old, shared []byte) error {
	differs, err := s.TakeShared(ctx, old, shared)
	if err != nil {
		return fmt.Errorf("the settings of the rules of the group do not fit this node: %w", err)
	}
	if differs {
		s.core.ForWAF.ReloadShared(ctx)
	}
	return nil
}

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
	o, _ := auditlog.OriginOf(ctx) // the command and the host account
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
	e := auditlog.Entry{Action: "rule_repository.sync", Operation: o.Operation, Actor: o.Actor, Subject: repository.String()}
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
	o, _ := auditlog.OriginOf(ctx) // the command and the host account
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
	e := auditlog.Entry{Action: "rule_repository.reset", Operation: o.Operation, Actor: o.Actor, Subject: repository.String()}
	if after := v.AuditState(); !reflect.DeepEqual(before, after) {
		e.Before, e.After = before, after
	}
	return s.auditStands(ctx, resp, e)
}

// auditStands writes the entry of a change that is made already and is no
// part of schild.db. When the entry cannot be written the answer is an
// error that says the change stands (contracts/audit.md section 4).
func (s *WAFService) auditStands(ctx context.Context, resp host_commands.Response, e auditlog.Entry) host_commands.Response {
	if err := s.core.Audit.Write(ctx, e); err != nil {
		s.core.Log.Error("audit entry not written, the change stands", "action", e.Action, "operation", e.Operation, "err", err)
		resp.OK, resp.Stands, resp.Error = false, true, "the audit entry could not be written: "+err.Error()
	}
	return resp
}

var (
	_ modules.SchildService     = (*WAFService)(nil)
	_ waf.Rules                 = (*WAFService)(nil)
	_ cluster.HasSharedTables   = (*WAFService)(nil)
	_ ruleset.RuleRepositories  = (*WAFService)(nil)
	_ host_commands.HasCommands = (*WAFService)(nil)
)

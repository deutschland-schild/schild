package internal

import (
	"context"
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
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
	storage storage.Storage  // of Connect
	events  events.EventLog  // of Connect
	hotPath hot_path.HotPath // of Connect
	// audit is of Connect, the same one in every config.
	audit    audit_log.AuditLog
	released released_clients.ReleasedClients // of Connect

	// state
	started bool
}

func NewWAFService(settings config.WAFConfig, s *WAFState) *WAFService {
	return &WAFService{settings: settings, WAFState: s}
}

func (s *WAFService) Connect(builtModules modules.BuiltModules) error {
	var err error
	if s.storage, err = builtModules.FindRequired[storage.Storage](); err != nil {
		return err
	}
	with, err := builtModules.FindOrAbsent(metrics.NoMetrics)
	if err != nil {
		return err
	}
	s.useMetrics(with.Metrics())
	if s.events, err = builtModules.FindOrAbsent(events.NoEventLog); err != nil {
		return err
	}
	if s.audit, err = builtModules.FindOrAbsent(audit_log.NoAuditLog(s.storage.Database())); err != nil {
		return err
	}
	if s.hotPath, err = builtModules.FindRequired[hot_path.HotPath](); err != nil {
		return err
	}
	if s.released, err = builtModules.FindOrAbsent[released_clients.ReleasedClients](released_clients.NoReleasedClients); err != nil {
		return err
	}
	return s.useEvaluationLimits(s.settings, s.hotPath.MemoryLimit())
}

// Load compiles the rules for the first config only. The next ones take them over as they
// are, so it refuses settings that require rebuilding the compiled rules (such as paranoia
// level or switching a repository across off).
//
// TEMPORARY: until the WAFState can build the rules anew for a config and give them back
// when it is refused.
func (s *WAFService) Load(ctx context.Context) error {
	if s.RuleRegistry == nil {
		return s.load(ctx, s.settings, s.storage, s.events, s.audit, s.hotPath, s.released)
	}
	return s.checkSettings()
}

// CheckChangedSettings re-checks s.settings right before Apply commits the reload,
// catching dashboard mode switches (such as switching a repository to off) that happened
// after Load.
func (s *WAFService) CheckChangedSettings() error {
	if s.RuleRegistry == nil {
		return nil
	}
	return s.checkSettings()
}

func (s *WAFService) checkSettings() error {
	if changed := s.ChangedSettings(s.settings); len(changed) > 0 {
		for i, key := range changed {
			changed[i] = "waf." + key
		}
		return fmt.Errorf("a reload cannot change %s yet: restart schild to apply it, or take the change back", strings.Join(changed, ", "))
	}
	return nil
}

// ComeIntoForce puts the new config's live-reloadable WAF settings in force before
// requests take over and before the applied config is recorded.
func (s *WAFService) ComeIntoForce(context.Context) {
	if s.RuleRegistry != nil {
		if err := s.UseConfig(s.settings); err != nil {
			// A concurrent dashboard/agent switch crossed off between CheckChangedSettings
			// and here. Keep the previous config base so the compiled engine stays in sync.
			s.core.Log.Error("a change of the waf settings is not applied", "err", err)
		}
	}
}

func (*WAFService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*WAFService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (s *WAFService) Start() {
	s.started = true
	s.addRunningConfig()
}

// Stop also comes for a config that never started: it must not count that one.
func (s *WAFService) Stop() {
	if s.started {
		s.started = false
		s.removeRunningConfig()
	}
}

var (
	_ modules.SchildService                                = (*WAFService)(nil)
	_ modules.ConnectsToOthers                             = (*WAFService)(nil)
	_ modules.LoadsStoredState                             = (*WAFService)(nil)
	_ modules.ChecksChangedSettings                        = (*WAFService)(nil)
	_ modules.ComesIntoForce                               = (*WAFService)(nil)
	_ modules.ReloadsOnSignal                              = (*WAFService)(nil)
	_ waf.Rules                                            = (*WAFService)(nil)
	_ waf.Inspections                                      = (*WAFService)(nil)
	_ waf.CalledFromHotPath                                = (*WAFService)(nil)
	_ hot_path.ProvidesFinishedStage                       = (*WAFService)(nil)
	_ cluster.ProvidesGroupExchanges                       = (*WAFService)(nil)
	_ cluster.ProvidesFollowedKeys                         = (*WAFService)(nil)
	_ cluster.ProvidesSharedTables                         = (*WAFService)(nil)
	_ cluster.ProvidesSharedValues                         = (*WAFService)(nil)
	_ cluster.ProvidesLocalRulesText                       = (*WAFService)(nil)
	_ ruleset.RuleRepositories                             = (*WAFService)(nil)
	_ ruleset.RuleExceptions                               = (*WAFService)(nil)
	_ settings_introspection.ProvidesSettingsIntrospection = (*WAFService)(nil)
)

package impl

import (
	"context"
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/for_cluster"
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
	store   *store.Store     // of Connect
	hotPath hot_path.HotPath // of Connect

	// state
	started bool
}

func NewWAFService(settings config.WAFConfig, s *WAFState) *WAFService {
	return &WAFService{settings: settings, WAFState: s}
}

func (s *WAFService) Connect(others modules.Others) error {
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	s.store = found.Database()
	with, err := modules.FindOrAbsent(others, metrics.NoMetrics)
	if err != nil {
		return err
	}
	s.useMetrics(with.Metrics())
	if s.hotPath, err = modules.FindRequired[hot_path.HotPath](others); err != nil {
		return err
	}
	return s.useEvaluationLimits(s.hotPath.MemoryLimit())
}

// Load compiles the rules for the first config only. The next ones take them over as they
// are, so it refuses settings that are others than those the rules were built with.
//
// TEMPORARY: until the WAFState can build the rules anew for a config and give them back
// when it is refused.
func (s *WAFService) Load(ctx context.Context) error {
	if s.RuleRegistry == nil {
		return s.load(ctx, s.settings, s.store, s.hotPath)
	}
	if changed := s.ChangedSettings(s.settings); len(changed) > 0 {
		for i, key := range changed {
			changed[i] = "apps.schild.modules.waf." + key
		}
		return fmt.Errorf("a reload cannot change %s yet: restart schild to apply it, or take the change back", strings.Join(changed, ", "))
	}
	return nil
}

func (*WAFService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*WAFService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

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

// GroupExchanges hand on the index of the hub one gateway downloaded.
func (s *WAFService) GroupExchanges() []cluster.GroupExchange {
	return []cluster.GroupExchange{s.hubExchange.GroupExchange()}
}

func (s *WAFService) FollowedKeys() []cluster.FollowedKey { return s.hubExchange.FollowedKeys() }

func (s *WAFService) SharedTables() []cluster.SharedTable {
	return for_cluster.SharedTables(s.core.ForWAF.ReloadShared)
}

func (s *WAFService) SharedValues() []cluster.SharedValue {
	return for_cluster.SharedValues(s, s.core.ForWAF.ReloadShared)
}

var (
	_ modules.SchildService          = (*WAFService)(nil)
	_ modules.ConnectsToOthers       = (*WAFService)(nil)
	_ modules.LoadsStoredState       = (*WAFService)(nil)
	_ waf.Rules                      = (*WAFService)(nil)
	_ waf.Inspections                = (*WAFService)(nil)
	_ hot_path.ProvidesInspectStage  = (*WAFService)(nil)
	_ hot_path.ProvidesFinishedStage = (*WAFService)(nil)
	_ cluster.HasGroupExchanges      = (*WAFService)(nil)
	_ cluster.HasFollowedKeys        = (*WAFService)(nil)
	_ cluster.HasSharedTables        = (*WAFService)(nil)
	_ cluster.HasSharedValues        = (*WAFService)(nil)
	_ ruleset.RuleRepositories       = (*WAFService)(nil)
)

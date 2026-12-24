package impl

import (
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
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

func (s *WAFService) Connect(others modules.Others) error {
	with, err := modules.FindOrAbsent(others, metrics.NoMetrics)
	if err != nil {
		return err
	}
	s.useMetrics(with.Metrics())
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
	_ modules.SchildService     = (*WAFService)(nil)
	_ modules.ConnectsToOthers  = (*WAFService)(nil)
	_ waf.Rules                 = (*WAFService)(nil)
	_ cluster.HasGroupExchanges = (*WAFService)(nil)
	_ cluster.HasFollowedKeys   = (*WAFService)(nil)
	_ cluster.HasSharedTables   = (*WAFService)(nil)
	_ cluster.HasSharedValues   = (*WAFService)(nil)
	_ ruleset.RuleRepositories  = (*WAFService)(nil)
)

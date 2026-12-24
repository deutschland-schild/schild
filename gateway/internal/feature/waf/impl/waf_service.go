package impl

import (
	"context"
	"fmt"
	"strings"

	contract "github.com/deutschland-schild/schild/contract/cluster"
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

var (
	_ modules.SchildService    = (*WAFService)(nil)
	_ waf.Rules                = (*WAFService)(nil)
	_ cluster.HasSharedTables  = (*WAFService)(nil)
	_ cluster.HasSharedValues  = (*WAFService)(nil)
	_ ruleset.RuleRepositories = (*WAFService)(nil)
)

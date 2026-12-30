package registry

import (
	"context"
	"strconv"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/waf/config"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/engine"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
)

// crsRepository is the repository crs: the OWASP CRS embedded in the binary. It
// blocks by anomaly score; a rule's effect is that of the repository.
type crsRepository struct {
	registry *RuleRegistry
	version  string
}

func (c *crsRepository) ID() rules.Repository { return rules.RepoCRS }

// Rules lists the detection rules up to the paranoia level (FEAT-02): flow
// control, the setup check and the correlation report are no findings.
func (c *crsRepository) Rules() []RepositoryRule {
	pl := c.registry.settings.inForce().CRS.ParanoiaLevel
	list := engine.CRSRules(pl)
	out := make([]RepositoryRule, 0, len(list))
	for _, r := range list {
		out = append(out, RepositoryRule{ID: strconv.Itoa(r.ID), Msg: r.Msg, Version: c.version, Paranoia: r.Paranoia, SecLang: r.Text, File: r.File,
			Input: rules.Input{Origin: rules.OriginRelease}})
	}
	return out
}

func (c *crsRepository) Describe(v *ruleset.RepositoryView, _ rules.EnforcementMode) {
	now := c.registry.settings.inForce()
	crs, base := now.CRS, now.base.With(config.WAFRuntimeConfig{}).CRS
	v.Name, v.Origin, v.Licence = "OWASP CRS", "built_in", "Apache-2.0"
	v.CRS = &ruleset.CRSInfo{ParanoiaLevel: crs.ParanoiaLevel, InboundAnomalyThreshold: crs.InboundAnomalyThreshold,
		ConfigParanoiaLevel: base.ParanoiaLevel, ConfigInboundAnomalyThreshold: base.InboundAnomalyThreshold,
		Fixed: now.base.CRS.FixedNumbers(), LivewireException: *crs.LivewireException, Version: c.version}
	for i := range v.CRS.RulesPerLevel {
		v.CRS.RulesPerLevel[i] = len(engine.CRSRules(i + 1))
	}
}

// Apply sets the CRS of the WAF: off leaves it out, detect and block build
// the same rules, the gate decides by the mode. Disabled rules leave with
// SecRuleRemoveById after the CRS include.
func (c *crsRepository) Apply(cfg *engine.Config, mode rules.EnforcementMode, disabled []int) {
	crs := c.registry.settings.inForce().CRS
	cfg.CRS = mode != rules.EnforcementOff
	cfg.ParanoiaLevel, cfg.AnomalyThreshold, cfg.Livewire = crs.ParanoiaLevel, crs.InboundAnomalyThreshold, *crs.LivewireException
	cfg.CRSRemove = disabled
}

func (c *crsRepository) Sync(context.Context) (ruleset.SyncResult, error) {
	return ruleset.SyncResult{}, ruleset.ErrNotSupported
}
func (c *crsRepository) Reset(context.Context) error { return ruleset.ErrNotSupported }

var _ Repository = (*crsRepository)(nil)

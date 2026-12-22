package registry

import (
	"context"
	"strconv"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// crsRepository is the repository crs: the OWASP CRS embedded in the binary. It
// blocks by anomaly score; a rule's effect is that of the repository.
type crsRepository struct {
	registry *RuleRegistry
	version  string
}

func (c *crsRepository) ID() string { return rules.RepoCRS }

// Rules lists the detection rules up to the paranoia level (FEAT-02): flow
// control, the setup check and the correlation report are no findings.
func (c *crsRepository) Rules() []RepositoryRule {
	pl := c.registry.cfg().Rules.CRS.ParanoiaLevel
	list := engine.CRSRules(pl)
	out := make([]RepositoryRule, 0, len(list))
	for _, r := range list {
		out = append(out, RepositoryRule{ID: strconv.Itoa(r.ID), Msg: r.Msg, Version: c.version, Paranoia: r.Paranoia, SecLang: r.Text, File: r.File,
			Input: rules.Input{Origin: rules.OriginRelease}})
	}
	return out
}

func (c *crsRepository) Describe(v *ruleset.RepositoryView, _ string) {
	crs := c.registry.cfg().Rules.CRS
	v.Name, v.Origin, v.Licence = "OWASP CRS", "built_in", "Apache-2.0"
	base := c.registry.options.Settings.CRSSettings()
	if base.ParanoiaLevel == 0 {
		base.ParanoiaLevel = config.DefaultParanoiaLevel
	}
	if base.InboundAnomalyThreshold == 0 {
		base.InboundAnomalyThreshold = config.DefaultInboundAnomalyThreshold
	}
	v.CRS = &ruleset.CRSInfo{ParanoiaLevel: crs.ParanoiaLevel, InboundAnomalyThreshold: crs.InboundAnomalyThreshold,
		ConfigParanoiaLevel: base.ParanoiaLevel, ConfigInboundAnomalyThreshold: base.InboundAnomalyThreshold,
		LivewireException: *crs.LivewireException, Version: c.version}
}

// Apply sets the CRS of the WAF: off leaves it out, detect and block build
// the same rules, the gate decides by the state. Disabled rules leave with
// SecRuleRemoveById after the CRS include.
func (c *crsRepository) Apply(cfg *engine.Config, state string, disabled []int) {
	crs := c.registry.cfg().Rules.CRS
	cfg.CRS = state != rules.StateOff
	cfg.ParanoiaLevel, cfg.AnomalyThreshold, cfg.Livewire = crs.ParanoiaLevel, crs.InboundAnomalyThreshold, *crs.LivewireException
	cfg.CRSRemove = disabled
}

func (c *crsRepository) Sync(context.Context) (ruleset.SyncResult, error) {
	return ruleset.SyncResult{}, ruleset.ErrNotSupported
}
func (c *crsRepository) Reset(context.Context) error { return ruleset.ErrNotSupported }

var _ Repository = (*crsRepository)(nil)

package registry

import (
	"context"
	"strconv"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf_crowdsec"
)

// crowdsecRepository is the repository crowdsec: the CrowdSec Hub virtual patches
// of internal/feature/waf_crowdsec, an image snapshot plus updates fetched while the gateway
// runs. Its rules reach the WAF through the composer's hub builder.
type crowdsecRepository struct {
	registry *RuleRegistry
	source   *waf_crowdsec.Source
}

func (c *crowdsecRepository) ID() rules.Repository { return rules.RepoCrowdsec }

func (c *crowdsecRepository) Rules() []RepositoryRule {
	list := c.source.Rules()
	out := make([]RepositoryRule, 0, len(list))
	for i := range list {
		r := &list[i]
		v := r.View
		text := ""
		for j, g := range r.SecLang {
			if j > 0 {
				text += "\n"
			}
			text += g
		}
		out = append(out, RepositoryRule{ID: strconv.Itoa(r.BaseID), Name: v.Name, Msg: r.Msg, Version: v.Version, SecLang: text, Input: r.Input, Crowdsec: &v})
	}
	return out
}

func (c *crowdsecRepository) Describe(v *ruleset.RepositoryView, state rules.State) {
	sum := c.source.Summary(state)
	v.Name, v.Origin, v.Licence = "CrowdSec Hub", "remote", "MIT"
	v.Counts.Skipped, v.LastChangeAt = sum.Skipped, sum.LastChangeAt
	info := sum.Info
	v.Crowdsec = &info
}

// Apply leaves the crowdsec rules to internal/feature/waf_crowdsec: they load, update and
// unload through the composer's hub builder.
func (c *crowdsecRepository) Apply(*engine.Config, rules.State, []int) {}

// Sync checks the hub now; the outcome is in the status.
func (c *crowdsecRepository) Sync(ctx context.Context) (ruleset.SyncResult, error) {
	c.source.Check(ctx)
	return ruleset.SyncResult{Rules: len(c.source.Rules())}, nil
}

// Reset goes back to the image snapshot (FEAT-02).
func (c *crowdsecRepository) Reset(ctx context.Context) error { return c.source.Reset(ctx) }

var _ Repository = (*crowdsecRepository)(nil)

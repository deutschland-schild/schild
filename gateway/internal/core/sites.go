package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/operator_caddyfile"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// websitesView derives the websites of cfg (v0.5, FEAT-04): the Caddyfile site
// blocks in ingress mode, upstream.site_hosts in proxy mode. A Caddyfile
// that cannot be read gives the one website "default" (the adapter
// refuses it anyway).
func (gw *Gateway) websitesView(cfg *config.Site) *sites.View {
	var v *sites.View
	if gw.first != nil {
		v = gw.first.view
	} else {
		v = deriveWebsites(cfg, gw.dataDir, gw.membership, nil, gw.maxTrackedWebsites())
	}
	if !cfg.CaddyIngress() {
		return v
	}
	switch {
	case notDerived(v):
		gw.log.Warn("websites not derived from the Caddyfile, counting everything as one website", "err", v.Err)
	case v.Err != nil:
		gw.log.Warn("a Caddyfile block is no website (dropped), the other websites stay", "err", v.Err, "count", len(v.Websites()))
	default:
		gw.log.Info("websites", "count", len(v.Websites()), "tracked", v.Tracked(), "other", v.Untracked())
	}
	return v
}

// websiteSettingsLeft lists the ids under websites of schild.yaml that no
// website of the view has, sorted (FEAT-02, FEAT-04, contracts/website-scope.md section
// 3: a warning at the start and at every load, never an error). A website
// that is only in ingress.unprotected_sites counts as none: schild sees no
// request of it.
func websiteSettingsLeft(cfg *config.Site, v *sites.View) []string {
	var left []string
	for id := range cfg.Websites {
		if w, ok := v.Website(id); !ok || w.Protection == websites.Unprotected {
			left = append(left, id)
		}
	}
	sort.Strings(left)
	return left
}

// protectedWebsites are the ids of the websites whose requests schild sees.
func (gw *Gateway) protectedWebsites() []string {
	var ids []string
	for _, w := range gw.Sites.View().Websites() {
		if w.Protection != websites.Unprotected {
			ids = append(ids, w.ID)
		}
	}
	return ids
}

// notDerived: the Caddyfile gave no websites, everything counts as one.
func notDerived(v *sites.View) bool {
	return v.Err != nil && len(v.Websites()) == 1 && v.Websites()[0].ID == websites.DefaultID
}

// deriveWebsites is websitesView without the log lines; prev is the view a
// running gateway has (sites.NewViewAfter), nil at a start. maxTracked websites
// have numbers of their own (0: the default); it changes nothing else.
func deriveWebsites(cfg *config.Site, dataDir string, membership *cluster.Membership, prev *sites.View, maxTracked int) *sites.View {
	if !cfg.CaddyIngress() {
		return deriveWebsitesOf(cfg, dataDir, membership, prev, maxTracked, nil)
	}
	// A Caddyfile that cannot be read is named by the reading below, and
	// routes that cannot be read by the look of the routes.
	text, _ := os.ReadFile(cfg.Ingress.Caddyfile)
	additional, _ := operator_caddyfile.Additional(dataDir)
	if len(text) == 0 {
		return deriveWebsitesOf(cfg, dataDir, membership, prev, maxTracked, nil)
	}
	return deriveWebsitesOf(cfg, dataDir, membership, prev, maxTracked, operator_caddyfile.WithAdditional(text, additional))
}

// deriveWebsitesOf is deriveWebsites with body in place of the Caddyfile's
// text (nil: the file).
func deriveWebsitesOf(cfg *config.Site, dataDir string, membership *cluster.Membership, prev *sites.View, maxTracked int, body []byte) *sites.View {
	if !cfg.CaddyIngress() {
		return sites.NewView(websites.Input{Mode: websites.ModeProxy, SiteHosts: cfg.Upstream.SiteHosts, MaxTracked: maxTracked})
	}
	in := websites.Input{Mode: websites.ModeIngress, UnprotectedSites: cfg.Ingress.UnprotectedSites, MaxTracked: maxTracked}
	ing, err := operator_caddyfile.CheckText(cfg, dataDir, membership, body)
	if ing != nil {
		in.Blocks, err = caddymodule.SiteBlocksOf(cfg.Ingress.Caddyfile, body, ing.Check)
	}
	v := sites.NewViewAfter(prev, in)
	if err != nil && v.Err == nil {
		v = sites.NewView(websites.Input{Mode: websites.ModeProxy, MaxTracked: maxTracked})
		v.Source = websites.SourceCaddyfile
		v.Err = err
	}
	v.Blocks = in.Blocks
	return v
}

// WebsiteCount is the number of websites of cfg (the metrics.db bound of
// the disk budget grows with it; preflight runs before the gateway exists). A group
// changes nothing of it.
func WebsiteCount(cfg *config.Site, dataDir string) int {
	return len(deriveWebsites(cfg, dataDir, nil, nil, 0).Websites())
}

// configSHA is the hash of the effective configuration (annotations), with the settings
// of the rules.
// rules is what the module schild.behaviour applies, nil without it.
func (gw *Gateway) configSHA(c *config.Site, rules *behaviour.SettingsInForce) string {
	raw, _ := json.Marshal(struct {
		*config.Site
		Behaviour *behaviour.SettingsInForce `json:"behaviour"`
	}{c, rules})
	if r := gw.rules(); r != nil {
		raw = append(raw, r.SettingsText()...)
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// logConfigChange appends to the configuration change log when the hash
// or the mode differs from the last entry (start and dashboard changes).
func (gw *Gateway) logConfigChange(ctx context.Context, at time.Time, prevMode string, c *config.Site) {
	sha := gw.configSHA(c, gw.behaviourInForce())
	last, err := gw.Store.LastConfigChange(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return
	}
	if last != nil {
		if last.SHA256 == sha {
			return
		}
		if prevMode == "" {
			prevMode = last.ModeTo
		}
	}
	if err := gw.Store.AddConfigChange(ctx, store.ConfigChange{Time: at, ModeFrom: prevMode, ModeTo: c.Mode, SHA256: sha}); err != nil {
		gw.log.Warn("configuration change log", "err", err)
	}
}

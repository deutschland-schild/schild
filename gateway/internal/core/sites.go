package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// websitesView derives the websites of cfg (v0.5, FEAT-04): the Caddyfile site
// blocks in ingress mode, upstream.site_hosts in proxy mode. A Caddyfile
// that cannot be read gives the one website "default" (the adapter
// refuses it anyway).
func (gw *Gateway) websitesView(cfg *config.Site) *sites.View {
	var v *sites.View
	if gw.first != nil {
		v = gw.first.View
	} else {
		v = caddy_config.DeriveWebsites(cfg, gw.dataDir, gw.opts.Modules.Factories, nil, gw.maxTrackedWebsites())
	}
	if !cfg.CaddyIngress() {
		return v
	}
	switch {
	case caddy_config.NotDerived(v):
		gw.log.Warn("websites not derived from the Caddyfile, counting everything as one website", "err", v.Err)
	case v.Err != nil:
		gw.log.Warn("a Caddyfile block is no website (dropped), the other websites stay", "err", v.Err, "count", len(v.Websites()))
	default:
		gw.log.Info("websites", "count", len(v.Websites()), "tracked", v.Tracked(), "other", v.Untracked())
	}
	return v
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

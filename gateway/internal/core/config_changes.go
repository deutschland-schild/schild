package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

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

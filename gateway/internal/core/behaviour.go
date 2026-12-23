package core

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// tellSettings hands the settings to the modules of set that prepare them.
// Called with a.mu held, or before anything else runs.
func (gw *Gateway) tellSettings(ctx context.Context, set *moduleSet, c *config.Site) {
	take := modules.All[modules.TakesSettings](modules.SchildCore{Services: func() []modules.SchildService { return set.running }})
	if len(take) == 0 {
		return
	}
	s := modules.Settings{Site: c, InstalledAt: gw.InstalledAt(ctx)}
	for _, m := range take {
		m.UseSettings(ctx, s)
	}
}

// SetInstalledAt moves the first-start date (tests, migrations) and
// re-applies the behaviour configuration (FEAT-06 learning period).
func (gw *Gateway) SetInstalledAt(ctx context.Context, t time.Time) error {
	if err := gw.Store.Put(ctx, installedAtKey, []byte(t.UTC().Format(time.RFC3339))); err != nil {
		return err
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	gw.tellSettings(ctx, gw.modules.Load(), gw.Config())
	return nil
}

// InstalledAt is the first start of this data directory.
func (gw *Gateway) InstalledAt(ctx context.Context) time.Time {
	raw, err := gw.Store.Get(ctx, installedAtKey)
	if err != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, string(raw))
	return t
}

// noteChangedSettings writes the log of config changes after a module changed its settings
// itself.
func (gw *Gateway) noteChangedSettings(ctx context.Context) {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	c := gw.Config()
	gw.logConfigChange(ctx, time.Now().UTC(), c.Mode, c)
}

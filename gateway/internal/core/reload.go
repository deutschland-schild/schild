package core

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// StartOnlyError refuses a reload that changes settings only a start reads.
type StartOnlyError struct {
	Keys []string // sorted, e.g. "node_name"
}

func (e *StartOnlyError) Error() string {
	return "a reload cannot change " + strings.Join(e.Keys, ", ") + " yet: restart schild to apply it, or take the change back"
}

// ConfigChange is a checked config that can take the place of the one a running gateway has.
type ConfigChange struct {
	gw *Gateway
	// next is the Caddyfile that comes with it, nil without one. routes: it
	// is a load of the routes, and the Caddyfile of the operator is as before.
	next   *caddy_config.CheckedCaddyfile
	routes bool
	// modules are those made for it.
	modules *moduleSet
	// paused are the services that change nothing until the reload is through. They are
	// those that ran at the check, also when Apply has replaced them.
	paused []modules.PausesChangesDuringReload
	resume sync.Once
}

// CheckLoad checks whether a config can take the place of the running one: with the settings
// of the gateway itself, the Caddyfile file and the modules loaded. Without a Caddyfile the
// operator wrote the sites for a Caddy of his own, and schild does not know them. It changes
// nothing. Until Apply or Discard the changes of the services stay paused, such as those of an
// access lock. After an error they are not.
func (gw *Gateway) CheckLoad(ctx context.Context, settings gateway_settings.GatewaySettings, file *caddy_config.Caddyfile, loaded LoadedModules) (checked *ConfigChange, err error) {
	if err := gw.checkSameModules(loaded.Factories); err != nil {
		return nil, err
	}
	if err := gw.checkStartOnly(settings, loaded.Factories); err != nil {
		return nil, err
	}
	c := &ConfigChange{gw: gw, paused: gw.pauseChanges()}
	defer func() {
		if checked == nil { // after a panic too
			c.resumeChanges()
		}
	}()
	switch {
	case file == nil && gw.opts.Caddyfile == nil:
		err = gw.configFor("", loaded.Factories).CheckUnknownSites()
	case file == nil:
		err = errors.New("ingress: this gateway runs a Caddyfile that schild checks, and the config comes without one: load it with schild reload")
	case gw.opts.Caddyfile == nil:
		err = errors.New("ingress: this gateway runs in a Caddy whose sites schild does not know, and the config comes with a Caddyfile: restart to change that")
	default:
		c.routes = file.Replaces != ""
		if c.routes && !gw.modules.Load().sameSettings(loaded.Settings) {
			// The load would bring back the ones from before a reload that came in between.
			err = errors.New("ingress: the settings of the modules changed since the command read them, run it again")
			break
		}
		c.next, err = gw.checkLoaded(file, loaded.Factories)
	}
	if err == nil {
		c.modules, err = gw.makeModules(ctx, loaded, c.next)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// checkSameModules refuses a reload that adds or removes a module. Routes, database
// tables and shared state are collected at startup, so the loaded module set is fixed
// for the lifetime of a gateway process (RFC-0153).
func (gw *Gateway) checkSameModules(loaded map[string]modules.SchildServiceFactory) error {
	cur := gw.modules.Load().factories
	if len(cur) == len(loaded) {
		same := true
		for id := range cur {
			if _, ok := loaded[id]; !ok {
				same = false
				break
			}
		}
		if same {
			return nil
		}
	}
	return errors.New("a reload cannot change the loaded modules: restart schild to apply it")
}

// checkStartOnly refuses a reload that changes a setting that is read at the start only: every
// one of the gateway itself, and those the modules name.
func (gw *Gateway) checkStartOnly(settings gateway_settings.GatewaySettings, loaded map[string]modules.SchildServiceFactory) error {
	changed := gw.opts.Settings.ChangedKeys(&settings)
	for id, factory := range loaded {
		if m, ok := factory.(modules.HasStartOnlySettings); ok {
			changed = append(changed, m.StartOnlyChanges(gw.opts.Modules.Factories[id])...)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	slices.Sort(changed)
	return &StartOnlyError{Keys: changed}
}

// pauseChanges has the running services change nothing of their own, until resumeChanges
// gets what it returns.
func (gw *Gateway) pauseChanges() []modules.PausesChangesDuringReload {
	paused := gw.modules.Load().pausesChanges
	for _, m := range paused {
		m.PauseChanges()
	}
	return paused
}

func resumeChanges(paused []modules.PausesChangesDuringReload) {
	for _, m := range paused {
		m.ResumeChanges()
	}
}

// Modules are those of the new config. Its handlers keep them, so they are not the ones that
// run now.
func (c *ConfigChange) Modules() modules.BuiltModules { return c.modules.running }

// Discard ends the change, applied or not.
func (c *ConfigChange) Discard() { c.resumeChanges() }

// resumeChanges ends the pause of CheckLoad once: Discard also comes after Apply, when
// the next reload may have paused the same services.
func (c *ConfigChange) resumeChanges() {
	c.resume.Do(func() { resumeChanges(c.paused) })
}

// Apply puts the change in force. Settings made in the dashboard stay. ownWebsites are
// Options.OwnWebsites of the new config: at CheckLoad Caddy has not read its sites yet.
func (c *ConfigChange) Apply(ctx context.Context, ownWebsites *modules.WebsitesOfConfig) error {
	defer c.resumeChanges()
	gw := c.gw
	gw.mu.Lock()
	defer gw.mu.Unlock()
	// The dashboard may have changed them since CheckLoad.
	for _, m := range c.modules.checksChangedSettings {
		if err := m.CheckChangedSettings(); err != nil {
			return err
		}
	}
	// Nothing fails from here on, so the Caddyfile and the modules change together.
	if c.next != nil {
		c.applyCaddyfile()
	} else {
		gw.useOwnWebsites(ownWebsites)
	}
	gw.replaceModules(ctx, c.modules)
	if !c.routes { // the call that adds a route records it
		gw.recordAppliedConfig(ctx, c.next)
	}
	return nil
}

// replaceModules starts the modules of a new config and stops the old ones, in the order
// of their slots. It does not wait for those that take events or requests: they may still
// have some to send, and get nothing new. The end of the gateway waits for them, as for
// every loop.
//
// The calls the old modules still answer go on for a while (own_listener.StopServer). EndCalls
// is for the end of the gateway only.
func (gw *Gateway) replaceModules(ctx context.Context, set *moduleSet) {
	old := gw.modules.Load()
	gw.useModules(ctx, set)
	set.start()
	for slot := range modules.StopSlots() {
		if slot != modules.StopSlotListeners {
			old.stopSlot(slot)
		}
	}
	gw.loops.Start(gw.loopsCtx, "modules-stop", func(context.Context) { old.stopSlot(modules.StopSlotListeners) })
}

func (c *ConfigChange) applyCaddyfile() {
	gw := c.gw
	changed := !bytes.Equal(gw.ingress.Now().JSON, c.next.Ingress.JSON)
	gw.warnSettingsLeft(c.next.Websites)
	gw.putInForce(c.next)
	if changed && !c.routes { // the call that adds a route says it in the log
		gw.logIngressRuns(c.next)
	}
}

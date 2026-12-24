package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// liveKeys are the keys of schild.yaml a running gateway takes over at a
// reload, each with everything below it. All other keys are read when the
// state is built, so a reload that changes one is refused (CheckSite).
//
// TEMPORARY: the list, startOnlyChanges and StartOnlyError go in phase 4 of
// RFC-0153, when every module checks and applies its own settings. Each
// module that can do so shortens the list of refused keys until none is left.
//
// listen.proxy and upstream are the config of Caddy, which the reload
// replaces.
var liveKeys = []string{
	"audit.keep_days",
	"listen.proxy",
	"retention.max_size_mb",
	"retention.summaries_days",
	"upstream.timeout_ms",
	"upstream.url",
	"waiting_page",
}

// StartOnlyError refuses a reload that changes settings only a start reads.
type StartOnlyError struct {
	Keys []string // sorted, e.g. "ingress.trusted_proxies"
}

func (e *StartOnlyError) Error() string {
	return "a reload cannot change " + strings.Join(e.Keys, ", ") + " yet: restart schild to apply it, or take the change back"
}

// SiteChange is a checked schild.yaml that can take the place of the one a
// running gateway has.
type SiteChange struct {
	gw   *Gateway
	base map[string]any
	// next is the Caddyfile that comes with it, nil without one. routes: it
	// is a load of the routes, and the Caddyfile of the operator is as before.
	next   *caddy_config.CheckedCaddyfile
	routes bool
	// site are the settings with the change, modules those made for them (nil:
	// the ones that run stay).
	site    *config.Site
	modules *moduleSet
	// paused are the services that change nothing until the reload is through. They are
	// those that ran at the check, also when Apply has replaced them.
	paused []modules.PausesChangesDuringReload
	resume sync.Once
}

// CheckLoad checks whether a config with the schild.yaml body, read from
// path, and the Caddyfile file (nil: none) can take the place of the running
// one. ownSites: the operator wrote the sites of the config for Caddy, and
// schild does not know them (an xcaddy build). It changes nothing. Until
// Apply or Discard the changes of the services stay paused, such as those of an
// access lock. After an error they are not.
func (gw *Gateway) CheckLoad(ctx context.Context, path string, body []byte, file *caddy_config.Caddyfile, ownSites bool, loaded LoadedModules) (checked *SiteChange, err error) {
	c, err := gw.CheckSite(path, body)
	if err != nil {
		return nil, err
	}
	if err := gw.checkSameGroup(loaded.Factories); err != nil {
		return nil, err
	}
	c.paused = gw.pauseChanges()
	defer func() {
		if checked == nil { // after a panic too
			c.resumeChanges()
		}
	}()
	switch {
	case file != nil:
		if c.routes = file.Replaces != ""; c.routes {
			// A reload may have changed the settings since the load made
			// the config.
			c.base = gw.settingsFile()
		}
		if c.routes && !gw.modules.Load().sameSettings(loaded.Settings) {
			// The load would bring back the ones from before that change.
			err = errors.New("ingress: the settings of the modules changed since the command read them, run it again")
			break
		}
		c.next, err = gw.checkLoaded(gw.Config(), file, loaded.Factories)
	case gw.opts.Caddyfile != nil:
		err = errors.New("ingress: this gateway runs a Caddyfile that schild checks, and the config comes without one: load it with schild reload")
	case ownSites:
		err = gw.checkNothingLocked()
	case !c.site.CaddyIngress():
		err = gw.checkUpstream(c.site, loaded.Factories)
	}
	if err == nil {
		c.modules, err = gw.makeModules(ctx, loaded, c.site)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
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

// settingsFile is the content of the schild.yaml that runs.
func (gw *Gateway) settingsFile() map[string]any {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	return gw.base
}

// checkNothingLocked refuses a config with sites schild does not know while a
// website has an access lock or a maintenance mode: the config may serve it
// without them. Called while the changes are paused.
func (gw *Gateway) checkNothingLocked() error {
	cur := gw.Sites.View()
	on := slices.DeleteFunc(gw.lockedWebsites(), func(id string) bool {
		_, ok := cur.Website(id)
		return !ok
	})
	if len(on) == 0 {
		return nil
	}
	return fmt.Errorf("the access lock or the maintenance mode is on for %s, and schild cannot tell whether the new config still serves it that way. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), then reload", strings.Join(on, ", "))
}

// HotPath is that of the new config. The handlers of the config keep it, so it is not the
// one that runs now.
func (c *SiteChange) HotPath() hot_path.HotPath { return c.modules.hotPath }

// Discard ends the change, applied or not.
func (c *SiteChange) Discard() { c.resumeChanges() }

// resumeChanges ends the pause of CheckLoad once: Discard also comes after Apply, when
// the next reload may have paused the same services.
func (c *SiteChange) resumeChanges() {
	c.resume.Do(func() { resumeChanges(c.paused) })
}

// CheckSite checks whether the schild.yaml body, read from path, can take
// the place of the running one. It changes nothing.
func (gw *Gateway) CheckSite(path string, body []byte) (*SiteChange, error) {
	next, base, err := config_file.Parse(path, body)
	if err != nil {
		return nil, err
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	cur, err := siteOf(gw.base)
	if err != nil {
		return nil, err
	}
	keys, err := startOnlyChanges(cur, next)
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return nil, &StartOnlyError{Keys: keys}
	}
	gw.useRuntimeRetention(next)
	return &SiteChange{gw: gw, base: base, site: next}, nil
}

// Apply puts the change in force. Settings made in the dashboard stay.
func (c *SiteChange) Apply(ctx context.Context) error {
	defer c.resumeChanges()
	if c.next != nil {
		c.applyCaddyfile(ctx)
	}
	gw := c.gw
	gw.mu.Lock()
	defer gw.mu.Unlock()
	next, err := siteOf(c.base)
	if err != nil {
		return err
	}
	if c.modules != nil {
		// The dashboard may have changed them since CheckLoad.
		if m := c.modules.behaviour; m != nil {
			if err := m.CheckSettings(); err != nil {
				return err
			}
		}
	}
	gw.useRuntimeRetention(next)
	prev := gw.Config()
	gw.base = c.base
	// Last, because it is about the settings of the modules too.
	defer func() { gw.logConfigChange(ctx, time.Now().UTC(), prev.Mode, next) }()
	if c.modules != nil {
		// After the settings: the new modules read them, the old ones may
		// still answer requests on their way.
		defer gw.replaceModules(ctx, c.modules)
	}
	if reflect.DeepEqual(prev, next) {
		return nil
	}
	gw.cfg.Store(next)
	gw.auditConfigApplied(ctx, next)
	gw.useSite(ctx, next)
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

func (c *SiteChange) applyCaddyfile(ctx context.Context) {
	gw := c.gw
	changed := !bytes.Equal(gw.ingress.Now().JSON, c.next.Ingress.JSON)
	left := gw.settingsLeft(gw.Sites.View(), c.next.View)
	gw.putInForce(c.next)
	if len(left) > 0 {
		gw.log.Warn("no website has these names any more, so their browser check and their crawler rules apply to no website. A website is named by the first host of its block: keep that host first, or set them again for the new name", "names", left)
	}
	if c.routes {
		return // the call records it and says it in the log
	}
	gw.auditLoaded(ctx, c.next)
	if changed {
		gw.logIngressRuns(gw.Config(), c.next.Ingress)
	}
}

// startOnlyChanges lists the keys that differ between two files and that no
// reload applies, sorted. Both are parsed, so a default written out is no
// change.
func startOnlyChanges(cur, next *config.Site) ([]string, error) {
	var m [2]map[string]any
	for i, c := range []*config.Site{cur, next} {
		b, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &m[i]); err != nil {
			return nil, err
		}
	}
	var keys []string
	diffKeys("", m[0], m[1], &keys)
	sort.Strings(keys)
	return keys, nil
}

func diffKeys(prefix string, cur, next map[string]any, out *[]string) {
	seen := map[string]bool{}
	for _, m := range []map[string]any{cur, next} {
		for k := range m {
			if seen[k] {
				continue
			}
			seen[k] = true
			key := prefix + k
			if isLive(key) || reflect.DeepEqual(cur[k], next[k]) {
				continue
			}
			c, cok := cur[k].(map[string]any)
			n, nok := next[k].(map[string]any)
			if cok && nok {
				diffKeys(key+".", c, n, out)
				continue
			}
			*out = append(*out, key)
		}
	}
}

func isLive(key string) bool {
	for _, l := range liveKeys {
		if key == l || strings.HasPrefix(key, l+".") {
			return true
		}
	}
	return false
}

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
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
// replaces. mode means nothing any more (ADR-0004).
var liveKeys = []string{
	"allowlist",
	"audit.keep_days",
	"behaviour",
	"bots",
	"export",
	"geo",
	"host_check",
	"integration_api",
	"listen.proxy",
	"mode",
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
	a    *App
	base map[string]any
	// next is the Caddyfile that comes with it, nil without one. routes: it
	// is a load of the routes, and the Caddyfile of the operator is as before.
	next   *nextIngress
	routes bool
	// site are the settings with the change, modules those made for them (nil:
	// the ones that run stay).
	site    *config.Site
	modules *moduleSet
	unlock  func() // lets the access lock change again
}

// CheckLoad checks whether a config with the schild.yaml body, read from
// path, and the Caddyfile file (nil: none) can take the place of the running
// one. ownSites: the operator wrote the sites of the config for Caddy, and
// schild does not know them (an xcaddy build). from are the modules Caddy loaded
// for the config. It changes nothing. Until
// Discard nobody sets an access lock or a maintenance mode, so none is set for
// a website the config takes away.
func (a *App) CheckLoad(ctx context.Context, path string, body []byte, file *Caddyfile, ownSites bool, from map[string]modules.SchildServiceFactory) (*SiteChange, error) {
	if err := a.checkSameModules(from); err != nil {
		return nil, err
	}
	c, err := a.CheckSite(path, body)
	if err != nil {
		return nil, err
	}
	c.unlock = a.holdLocks()
	switch {
	case file != nil:
		if c.routes = file.Replaces != ""; c.routes {
			// A reload may have changed the settings since the load made
			// the config.
			c.base = a.settingsFile()
		}
		c.next, err = a.checkLoaded(a.Config(), file)
	case a.opts.Caddyfile != nil:
		err = errors.New("ingress: this gateway runs a Caddyfile that schild checks, and the config comes without one: load it with schild reload")
	case ownSites:
		err = a.checkNothingLocked()
	}
	if err == nil {
		c.modules, err = a.makeModules(ctx, from, c.site)
	}
	if err != nil {
		c.unlock()
		return nil, err
	}
	return c, nil
}

// settingsFile is the content of the schild.yaml that runs.
func (a *App) settingsFile() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.base
}

// checkNothingLocked refuses a config with sites schild does not know while a
// website has an access lock or a maintenance mode: the config may serve it
// without them. Called with the access lock held.
func (a *App) checkNothingLocked() error {
	cur := a.Sites.View()
	on := slices.DeleteFunc(a.lockedWebsites(), func(id string) bool {
		_, ok := cur.Website(id)
		return !ok
	})
	if len(on) == 0 {
		return nil
	}
	return fmt.Errorf("the access lock or the maintenance mode is on for %s, and schild cannot tell whether the new config still serves it that way. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), then reload", strings.Join(on, ", "))
}

// Discard ends the change, applied or not.
func (c *SiteChange) Discard() { c.unlock() }

// CheckSite checks whether the schild.yaml body, read from path, can take
// the place of the running one. It changes nothing.
func (a *App) CheckSite(path string, body []byte) (*SiteChange, error) {
	next, base, err := loadConfig(path, body)
	if err != nil {
		return nil, err
	}
	if err := CheckHostAgents(next, os.Getenv); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cur, err := mergeConfig(a.base, nil, nil)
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
	merged, err := mergeConfig(base, a.overlay, a.dashLimits)
	if err != nil {
		return nil, fmt.Errorf("%s does not fit the settings made in the dashboard: %w", path, err)
	}
	return &SiteChange{a: a, base: base, site: merged, unlock: func() {}}, nil
}

// Apply puts the change in force. Settings made in the dashboard stay.
func (c *SiteChange) Apply(ctx context.Context) error {
	defer c.unlock()
	if c.next != nil {
		c.applyCaddyfile(ctx)
	}
	a := c.a
	a.mu.Lock()
	defer a.mu.Unlock()
	next, err := mergeConfig(c.base, a.overlay, a.dashLimits)
	if err != nil {
		return err
	}
	prev := a.Config()
	a.base = c.base
	if c.modules != nil {
		// After the settings: the new modules read them, the old ones may
		// still answer requests on their way.
		defer a.replaceModules(ctx, c.modules)
	}
	if reflect.DeepEqual(prev, next) {
		return nil
	}
	a.cfg.Store(next)
	a.auditConfigApplied(ctx, next)
	a.applyRuntime(ctx, prev, next)
	return nil
}

// replaceModules starts the modules of a new config and stops the old ones. It
// does not wait for those that take events or requests: they may still have some
// to send, and get nothing new. The end of the gateway waits for them, as for
// every loop.
func (a *App) replaceModules(ctx context.Context, set *moduleSet) {
	old := a.modules.Load()
	a.useModules(ctx, set)
	set.start()
	old.stopOthers()
	old.stopMonitoring() // the new one goes on with the files
	a.startLoop(a.loopsCtx, "modules-stop", func(context.Context) { old.stopListeners() })
}

func (c *SiteChange) applyCaddyfile(ctx context.Context) {
	a := c.a
	changed := !bytes.Equal(a.ingress.now().json, c.next.ing.JSON)
	left := a.settingsLeft(a.Sites.View(), c.next.view)
	a.putInForce(c.next)
	if len(left) > 0 {
		a.log.Warn("no website has these names any more, so their browser check and their crawler rules apply to no website. A website is named by the first host of its block: keep that host first, or set them again for the new name", "names", left)
	}
	if c.routes {
		return // the call records it and says it in the log
	}
	a.auditLoaded(ctx, c.next)
	if changed {
		a.logIngressRuns(a.Config(), c.next.ing)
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

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// runningIngress is the Caddyfile this gateway runs with.
type runningIngress struct {
	mu  sync.Mutex
	cur ingressInForce
}

// ingressInForce is what runs at one moment.
type ingressInForce struct {
	json    []byte // the config Caddy runs; nil before the start and from the stop on
	storage string
	// text is the Caddyfile of the operator, additional the config that was
	// put behind it.
	text       []byte
	additional string
	sha        string // SHA-256 of both, hex
}

func (r *runningIngress) now() ingressInForce {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur
}

// set: Caddy runs n.
func (r *runningIngress) set(n *nextIngress) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cur = ingressInForce{json: n.ing.JSON, storage: n.ing.StorageRoot, text: n.text, additional: n.additional, sha: textSHA(withAdditional(n.text, n.additional))}
}

// stop refuses every later load.
func (r *runningIngress) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cur.json = nil
}

// withAdditional is the Caddyfile text with the additional config behind it.
func withAdditional(text []byte, additional string) []byte {
	if additional == "" {
		return text
	}
	return slices.Concat(text, []byte("\n\n"), []byte(additional))
}

func textSHA(text []byte) string {
	h := sha256.Sum256(text)
	return hex.EncodeToString(h[:])
}

func sameStorage(running ingressInForce, ing *caddymodule.Ingress) error {
	if ing.StorageRoot == running.storage {
		return nil
	}
	return fmt.Errorf("the certificate storage changes from %s to %s, that needs a restart", running.storage, ing.StorageRoot)
}

// sameListeners refuses a config that listens elsewhere than the running one.
func sameListeners(running, next []byte) error {
	old, err := caddymodule.ListenAddresses(running)
	if err != nil {
		return err
	}
	now, err := caddymodule.ListenAddresses(next)
	if err != nil {
		return err
	}
	if slices.Equal(old, now) {
		return nil
	}
	return fmt.Errorf("the listen addresses change from %s to %s, that needs a restart", strings.Join(old, ", "), strings.Join(now, ", "))
}

// checkLocked refuses a config that takes a website with an access lock or a
// maintenance mode out of how it is served. Called with the access lock held.
func (a *App) checkLocked(running ingressInForce, next *sites.View, nextJSON []byte) error {
	gone, err := a.lockedAndGone(running, a.Sites.View(), next, nextJSON)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		return fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile changes how its names are served. While it is on, every block that serves a name of the website stays as it is: its own blocks, and a block that shares a name with it (a wildcard host, the block without a host). So do the settings of its server and the TLS settings for its names. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or leave these blocks as they are", strings.Join(gone, ", "))
	}
	return nil
}

// lockedAndGone returns the websites with an access lock or a maintenance
// mode that next would not serve as cur does. nextJSON is the config of
// next, with the websites bound. Called with the access lock held.
//
// Such a website has to be served by the same routes as before: everything
// in the config that can decide a request for one of its names stays as it
// is (caddymodule.RoutesServing). Comparing the Caddyfile block by block missed
// a way out in every review: the order Caddy gives the blocks, a path, a
// port, a branch without schild, the errors of a block.
func (a *App) lockedAndGone(running ingressInForce, cur, next *sites.View, nextJSON []byte) ([]string, error) {
	var out []string
	for _, id := range a.lockedWebsites() {
		old, ok := cur.Website(id)
		if !ok {
			continue // was not in force before either
		}
		if now, ok := next.Website(id); !ok || now.Protection != websites.Protected {
			out = append(out, id)
			continue
		}
		anyName := cur.ID("") == id
		was, err := caddymodule.RoutesServing(running.json, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		now, err := caddymodule.RoutesServing(nextJSON, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		// The routes, and the blocks the websites of these names come
		// from: a schild handler without a website of its own looks the
		// Host up in them.
		// The order of the websites decides a name that two wildcard hosts
		// match equally well.
		if !slices.Equal(was, now) ||
			!slices.Equal(caddymodule.BlocksServing(cur.Blocks, old.Hosts, anyName), caddymodule.BlocksServing(next.Blocks, old.Hosts, anyName)) ||
			!slices.Equal(caddymodule.WebsitesServing(cur.Websites(), old.Hosts, anyName), caddymodule.WebsitesServing(next.Websites(), old.Hosts, anyName)) {
			out = append(out, id)
		}
	}
	return out, nil
}

// lockedWebsites lists the ids with an access lock or a maintenance mode,
// sorted.
func (a *App) lockedWebsites() []string {
	var ids []string
	for _, m := range modules.All[modules.LocksWebsites](a.core()) {
		ids = append(ids, m.LockedWebsites()...)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// holdLocks keeps the locks of the websites as they are until release is
// called.
func (a *App) holdLocks() (release func()) {
	var held []func()
	for _, m := range modules.All[modules.LocksWebsites](a.core()) {
		held = append(held, m.HoldLocks())
	}
	return func() {
		for _, f := range held {
			f()
		}
	}
}

// settingsLeft names the websites of cur that next no longer has and that
// have a browser check or a crawler rule: these follow the name of the
// website, and nothing refuses the change.
func (a *App) settingsLeft(cur, next *sites.View) []string {
	var out []string
	for _, w := range cur.Websites() {
		if _, ok := next.Website(w.ID); ok {
			continue
		}
		if a.HumanCheck != nil && a.HumanCheck.Lookup(w.ID) != nil || slices.ContainsFunc(modules.All[modules.HasWebsiteSettings](a.core()),
			func(m modules.HasWebsiteSettings) bool { return m.HasSettings(w.ID) }) {
			out = append(out, w.ID)
		}
	}
	return out
}

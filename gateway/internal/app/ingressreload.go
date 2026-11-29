package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/caddymod"
	"github.com/deutschland-schild/schild/gateway/internal/sites"
)

// runningIngress is the Caddyfile this gateway runs with, and the lock of
// its reloads. A reload and the stop of Caddy never overlap.
type runningIngress struct {
	mu      sync.Mutex
	json    []byte // the config Caddy runs; nil before the start and from the stop on
	storage string
}

// started notes the config Caddy runs. then runs before the first reload
// can: the audit entry of the start, so the digests stay in order.
func (r *runningIngress) started(ing *caddymod.Ingress, then func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.json, r.storage = ing.JSON, ing.StorageRoot
	then()
}

// stop waits for a reload that runs and refuses every later one.
func (r *runningIngress) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.json = nil
}

// IngressReload is the result of ReloadIngress.
type IngressReload struct {
	// Unchanged: the Caddyfile gives the config that runs, nothing was
	// loaded.
	Unchanged bool
	Websites  int
	Warnings  []string
	// NotAudited: the Caddyfile is in force, and its entry in the audit
	// log could not be written (ReloadIngressBy).
	NotAudited error
	// config is the config Caddy runs after the call; nil when the call
	// failed.
	config []byte
}

// ReloadIngress reads the Caddyfile again and puts it in force without a
// restart (D106). Everything a start checks is checked before anything
// changes; on an error the running Caddyfile stays. Requests that run end
// with the Caddyfile they started with. The gate, its counters and the state
// of a group do not notice.
//
// What it refuses, because it needs a restart: other listen addresses,
// another certificate storage. And a change that takes a website, or a host
// of it, out of an access lock or a maintenance mode that is on.
func (a *App) ReloadIngress(force bool) (IngressReload, error) {
	return a.reloadIngressBy(context.Background(), force, nil)
}

// ReloadIngressBy is ReloadIngress for a command: a reload that puts
// another config in force writes config.apply with the operation and the
// actor of by (contracts/audit.md section 4). The entry is written before
// the next reload starts, so the digests of two reloads are stored in the
// order of their loads. It has time of its own: the reload may have used up
// the time of ctx.
func (a *App) ReloadIngressBy(ctx context.Context, force bool, by auditlog.Origin) (IngressReload, error) {
	return a.reloadIngressBy(ctx, force, &by)
}

func (a *App) reloadIngressBy(ctx context.Context, force bool, by *auditlog.Origin) (IngressReload, error) {
	cfg := a.Config()
	if !cfg.CaddyIngress() {
		return IngressReload{}, errors.New("schild.yaml has no ingress.caddyfile, there is nothing to reload")
	}
	a.ingress.mu.Lock()
	defer a.ingress.mu.Unlock()
	if a.ingress.json == nil || a.Draining() {
		return IngressReload{}, errors.New("this gateway is starting or stopping")
	}
	res, err := a.reloadIngress(force)
	if err != nil {
		a.log.Error("ingress: the Caddyfile was not reloaded, the running one stays", "caddyfile", cfg.Ingress.Caddyfile, "err", err)
		return res, err
	}
	for _, w := range res.Warnings {
		a.log.Warn("ingress: "+w, "caddyfile", cfg.Ingress.Caddyfile)
	}
	if by != nil && res.config != nil {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWait)
		res.NotAudited = a.auditCaddyConfig(actx, res.config, *by)
		cancel()
		if res.NotAudited != nil {
			a.log.Error("audit entry not written, the Caddyfile is in force", "operation", by.Operation, "err", res.NotAudited)
		}
	}
	if res.Unchanged {
		a.log.Info("ingress: Caddyfile unchanged, nothing loaded", "caddyfile", cfg.Ingress.Caddyfile)
		return res, nil
	}
	a.log.Info("ingress: Caddyfile reloaded", "caddyfile", cfg.Ingress.Caddyfile, "websites", res.Websites)
	return res, nil
}

func (a *App) reloadIngress(force bool) (IngressReload, error) {
	cfg := a.Config()
	ing, err := a.PrepareIngress()
	var res IngressReload
	if ing != nil {
		res.Warnings = ing.Check.Warnings
	}
	if err != nil {
		return res, err
	}
	// As at a start: a lost token must not stop a change of other websites,
	// so it is a warning of the command and not a refusal.
	for _, p := range caddymod.DNSTokenProblems(ing.JSON) {
		res.Warnings = append(res.Warnings, p+"; schild obtains or renews no certificate that needs this token. Fix it and run schild ingress reload -force")
	}
	if ing.StorageRoot != a.ingress.storage {
		return res, fmt.Errorf("the certificate storage changes from %s to %s, that needs a restart", a.ingress.storage, ing.StorageRoot)
	}
	if err := sameListeners(a.ingress.json, ing.JSON); err != nil {
		return res, err
	}
	cur := a.Sites.View()
	next := deriveWebsites(cfg, a.dataDir, cur)
	if notDerived(next) {
		return res, fmt.Errorf("the websites cannot be read from the Caddyfile: %w", next.Err)
	}
	if next.Err != nil {
		res.Warnings = append(res.Warnings, "a Caddyfile block is no website (dropped), the other websites stay: "+next.Err.Error())
	}
	// The websites come from a second reading of the file: both have to be
	// the same file.
	if again, err := a.PrepareIngress(); err != nil || !bytes.Equal(again.JSON, ing.JSON) {
		return res, errors.New("the Caddyfile changed while it was read, run the reload again")
	}
	// No lock is set between the check and the load.
	a.accessMu.Lock()
	defer a.accessMu.Unlock()
	if ing.JSON, err = caddymod.BindWebsites(ing.JSON, next.Set.RouteWebsite); err != nil {
		return res, err
	}
	gone, err := a.lockedAndGone(cur, next, ing.JSON)
	if err != nil {
		return res, err
	}
	if len(gone) > 0 {
		return res, fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile changes how its names are served. While it is on, every block that serves a name of the website stays as it is: its own blocks, and a block that shares a name with it (a wildcard host, the block without a host). So do the settings of its server and the TLS settings for its names. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or leave these blocks as they are", strings.Join(gone, ", "))
	}
	res.Websites = len(next.Websites())
	if left := a.settingsLeft(cur, next); len(left) > 0 {
		res.Warnings = append(res.Warnings, "no website has the name "+strings.Join(left, ", ")+" any more, so its browser check and its crawler rules apply to no website. A website is named by the first host of its block: keep that host first, or set them again for the new name")
	}
	if left := websiteSettingsLeft(cfg, next); len(left) > 0 {
		res.Warnings = append(res.Warnings, "schild.yaml has settings under websites for "+strings.Join(left, ", ")+", and no website has that id, so they apply to no website. A website is named by the first host of its block: keep that host first, or change the id in schild.yaml")
	}
	if !force && bytes.Equal(ing.JSON, a.ingress.json) {
		res.Unchanged = true
		res.config = a.ingress.json
		return res, nil
	}
	commit, rollback := a.Sites.Swap(next)
	if err := caddymod.Load(ing.JSON); err != nil {
		rollback()
		return res, fmt.Errorf("load Caddyfile %s: %w", cfg.Ingress.Caddyfile, err)
	}
	commit()
	a.ingress.json = ing.JSON
	res.config = ing.JSON
	return res, nil
}

// sameListeners refuses a config that listens elsewhere than the running one.
func sameListeners(running, next []byte) error {
	old, err := caddymod.ListenAddresses(running)
	if err != nil {
		return err
	}
	now, err := caddymod.ListenAddresses(next)
	if err != nil {
		return err
	}
	if slices.Equal(old, now) {
		return nil
	}
	return fmt.Errorf("the listen addresses change from %s to %s, that needs a restart", strings.Join(old, ", "), strings.Join(now, ", "))
}

// lockedAndGone returns the websites with an access lock or a maintenance
// mode that next would not serve as cur does. nextJSON is the config of
// next, with the websites bound. Called with accessMu held.
//
// Such a website has to be served by the same routes as before: everything
// in the config that can decide a request for one of its names stays as it
// is (caddymod.RoutesServing). Comparing the Caddyfile block by block missed
// a way out in every review: the order Caddy gives the blocks, a path, a
// port, a branch without schild, the errors of a block.
func (a *App) lockedAndGone(cur, next *sites.View, nextJSON []byte) ([]string, error) {
	if a.Access == nil {
		return nil, nil
	}
	st := a.Access.State()
	ids := map[string]bool{}
	for id := range st.Entries {
		ids[id] = true
	}
	for id := range st.Maintenance {
		ids[id] = true
	}
	var out []string
	for id := range ids {
		old, ok := cur.Website(id)
		if !ok {
			continue // was not in force before either
		}
		if now, ok := next.Website(id); !ok || now.Protection != websites.Protected {
			out = append(out, id)
			continue
		}
		anyName := cur.ID("") == id
		was, err := caddymod.RoutesServing(a.ingress.json, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		now, err := caddymod.RoutesServing(nextJSON, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		// The routes, and the blocks the websites of these names come
		// from: a schild handler without a website of its own looks the
		// Host up in them.
		// The order of the websites decides a name that two wildcard hosts
		// match equally well.
		if !slices.Equal(was, now) ||
			!slices.Equal(caddymod.BlocksServing(cur.Blocks, old.Hosts, anyName), caddymod.BlocksServing(next.Blocks, old.Hosts, anyName)) ||
			!slices.Equal(caddymod.WebsitesServing(cur.Websites(), old.Hosts, anyName), caddymod.WebsitesServing(next.Websites(), old.Hosts, anyName)) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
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
		if a.HumanCheck != nil && a.HumanCheck.Lookup(w.ID) != nil || a.Crawlers != nil && a.Crawlers.Lookup(w.ID) != nil {
			out = append(out, w.ID)
		}
	}
	return out
}

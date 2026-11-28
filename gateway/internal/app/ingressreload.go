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
	if gone := a.lockedAndGone(cur, next); len(gone) > 0 {
		return res, fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile would serve it without. A website is named by the first host of its block. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or keep the blocks of the website as they are", strings.Join(gone, ", "))
	}
	if ing.JSON, err = caddymod.BindWebsites(ing.JSON, next.Set.RouteWebsite); err != nil {
		return res, err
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

// lockedAndGone returns what an access lock or a maintenance mode covers in
// cur and would not cover in next. Called with accessMu held.
func (a *App) lockedAndGone(cur, next *sites.View) []string {
	if a.Access == nil {
		return nil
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
		if _, ok := cur.Website(id); !ok {
			continue // was not in force before either
		}
		out = append(out, leavesWebsite(id, cur, next)...)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// leavesWebsite returns what the website id serves in cur and would not
// serve in next:
//
//   - the website itself, when it is gone or no longer runs through schild
//     in full,
//   - an address of its blocks that its blocks no longer name, letter for
//     letter: another port, another scheme or a path gives the rest of the
//     old address to whatever block matches it next,
//   - a branch in a block of it that answers without schild, when it had none,
//   - an address that is new in a block outside the website and that takes
//     requests from it: a name under a wildcard host of it, any name when
//     the website has the block without a host, a host of it in a block
//     that does not run schild,
//   - a new address schild cannot read: Caddy may serve it all the same.
//
// It refuses more than it must: an address the website keeps has to stay as
// it is written, and a new address outside counts by its host, whatever its
// scheme, port and path. The other way would open a lock.
func leavesWebsite(id string, cur, next *sites.View) []string {
	old, _ := cur.Website(id)
	now, ok := next.Website(id)
	if !ok || now.Protection != websites.Protected {
		return []string{id}
	}
	var out []string
	hadAny, hasAny := cur.ID("") == id, next.ID("") == id
	if hadAny && !hasAny {
		out = append(out, "the block without a host of "+id)
	}
	inside := func(b websites.Block, hosts []string, any bool) bool {
		if !b.Schild {
			return false
		}
		for _, addr := range b.Addresses {
			h, err := websites.ParseAddress(addr)
			if err != nil {
				return false
			}
			if h.ID() == websites.AnyID {
				if !any {
					return false
				}
			} else if !slices.Contains(hosts, h.Key) {
				return false
			}
		}
		return true
	}
	// The addresses of the website and of everything else, before and now.
	split := func(v *sites.View, hosts []string, any bool) (own, other map[string]bool, open bool) {
		own, other = map[string]bool{}, map[string]bool{}
		for _, b := range v.Blocks {
			in := inside(b, hosts, any)
			open = open || in && b.Open
			for _, addr := range b.Addresses {
				if in {
					own[strings.ToLower(addr)] = true
				} else {
					other[strings.ToLower(addr)] = true
				}
			}
		}
		return own, other, open
	}
	had, was, wasOpen := split(cur, old.Hosts, hadAny)
	has, _, isOpen := split(next, now.Hosts, hasAny)
	for addr := range had {
		if !has[addr] {
			out = append(out, addr+" of "+id)
		}
	}
	if isOpen && !wasOpen {
		out = append(out, "a part of "+id+" that answers without schild")
	}
	for _, b := range next.Blocks {
		if inside(b, now.Hosts, hasAny) {
			continue
		}
		for _, addr := range b.Addresses {
			// What stood outside the website before takes nothing new
			// from it: the addresses of the website are as they were.
			if was[strings.ToLower(addr)] {
				continue
			}
			h, err := websites.ParseAddress(addr)
			if err != nil {
				// schild cannot say what it serves, and Caddy may serve
				// it: a host name with an underscore, for one.
				out = append(out, addr+" (schild cannot read this address, so it may take requests of "+id+")")
				continue
			}
			if takesFrom(h, id, old.Hosts, cur) {
				out = append(out, addr+" of "+id)
			}
		}
	}
	return out
}

// takesFrom reports whether a block with the address h takes requests that
// cur gives to the website id with the hosts hosts.
func takesFrom(h websites.Host, id string, hosts []string, cur *sites.View) bool {
	switch {
	case h.ID() == websites.AnyID:
		return cur.ID("") == id
	case !strings.Contains(h.Key, "*"):
		return cur.ID(h.Key) == id
	case cur.ID("") == id:
		return true
	}
	// A wildcard address takes nothing from an exact host. It may take from
	// a wildcard host that matches a name it matches.
	labels := strings.Split(h.Key, ".")
	for _, o := range hosts {
		if !strings.Contains(o, "*") {
			continue
		}
		ol := strings.Split(o, ".")
		if len(ol) != len(labels) {
			continue
		}
		both := true
		for i := range ol {
			if ol[i] != labels[i] && ol[i] != "*" && labels[i] != "*" {
				both = false
				break
			}
		}
		if both {
			return true
		}
	}
	return false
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

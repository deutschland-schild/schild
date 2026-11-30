package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
)

const (
	routesFileName     = "routes.json"
	routeReloadDebounc = 150 * time.Millisecond
)

// routeManager holds the declarative cluster routes of this gateway and
// debounces Caddy reloads triggered by peer updates.
type routeManager struct {
	mu    sync.Mutex
	items map[string]routes.Route
	loaded bool
	timer *time.Timer
}

func (a *App) routesPath() string {
	return filepath.Join(a.dataDir, routesFileName)
}

func (a *App) ensureRoutesLocked() {
	if a.routes.loaded {
		return
	}
	a.routes.items = map[string]routes.Route{}
	a.routes.loaded = true
	raw, err := os.ReadFile(a.routesPath())
	if err != nil {
		return
	}
	var list []routes.Route
	if err := json.Unmarshal(raw, &list); err != nil {
		a.log.Warn("routes: ignoring unreadable routes.json", "err", err)
		return
	}
	for _, r := range list {
		if r.Validate() == nil {
			a.routes.items[r.ID] = r
		}
	}
}

func (a *App) saveRoutesLocked() error {
	list := make([]routes.Route, 0, len(a.routes.items))
	for _, r := range a.routes.items {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := a.routesPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.routesPath())
}

// ListRoutes returns all active declarative routes sorted by ID.
func (a *App) ListRoutes() []routes.Route {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	a.ensureRoutesLocked()
	out := make([]routes.Route, 0, len(a.routes.items))
	for _, r := range a.routes.items {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetRoute returns one declarative route by ID.
func (a *App) GetRoute(id string) (routes.Route, bool) {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	a.ensureRoutesLocked()
	r, ok := a.routes.items[id]
	return r, ok
}

// PutRoute validates, applies locally (zero-downtime Caddy reload), persists,
// and publishes a declarative route to the cluster.
func (a *App) PutRoute(ctx context.Context, r routes.Route) (IngressReload, error) {
	if err := r.Validate(); err != nil {
		return IngressReload{}, err
	}
	a.routes.mu.Lock()
	a.ensureRoutesLocked()
	candidate := make([]routes.Route, 0, len(a.routes.items)+1)
	for id, existing := range a.routes.items {
		if id != r.ID {
			candidate = append(candidate, existing)
		}
	}
	candidate = append(candidate, r)
	if err := routes.CheckHostConflicts(candidate); err != nil {
		a.routes.mu.Unlock()
		return IngressReload{}, err
	}
	merged, err := a.composeCaddyfile(candidate)
	if err != nil {
		a.routes.mu.Unlock()
		return IngressReload{}, err
	}
	a.routes.mu.Unlock()

	res, err := a.LoadIngress(merged, false)
	if err != nil {
		return res, err
	}

	a.routes.mu.Lock()
	a.routes.items[r.ID] = r
	saveErr := a.saveRoutesLocked()
	a.routes.mu.Unlock()
	if saveErr != nil {
		a.log.Error("routes: loaded in caddy, failed to persist routes.json", "id", r.ID, "err", saveErr)
	}
	if a.Cluster != nil {
		if _, err := a.Cluster.Publish(contract.ClassRoutes, r.ID, r, false, time.Time{}); err != nil {
			a.log.Warn("routes: failed to publish route to cluster", "id", r.ID, "err", err)
		}
	}
	return res, nil
}

// DeleteRoute removes a declarative route, reloads Caddy, persists, and
// publishes a tombstone to the cluster.
func (a *App) DeleteRoute(ctx context.Context, id string) (IngressReload, error) {
	a.routes.mu.Lock()
	a.ensureRoutesLocked()
	if _, ok := a.routes.items[id]; !ok {
		a.routes.mu.Unlock()
		return IngressReload{}, os.ErrNotExist
	}
	candidate := make([]routes.Route, 0, len(a.routes.items))
	for k, existing := range a.routes.items {
		if k != id {
			candidate = append(candidate, existing)
		}
	}
	merged, err := a.composeCaddyfile(candidate)
	if err != nil {
		a.routes.mu.Unlock()
		return IngressReload{}, err
	}
	a.routes.mu.Unlock()

	res, err := a.LoadIngress(merged, false)
	if err != nil {
		return res, err
	}

	a.routes.mu.Lock()
	delete(a.routes.items, id)
	saveErr := a.saveRoutesLocked()
	a.routes.mu.Unlock()
	if saveErr != nil {
		a.log.Error("routes: removed in caddy, failed to persist routes.json", "id", id, "err", saveErr)
	}
	if a.Cluster != nil {
		if _, err := a.Cluster.Publish(contract.ClassRoutes, id, nil, true, time.Now().Add(entryTombstoneKeep)); err != nil {
			a.log.Warn("routes: failed to publish route deletion to cluster", "id", id, "err", err)
		}
	}
	return res, nil
}

// composeCaddyfile merges the base ingress.caddyfile with rendered declarative routes.
func (a *App) composeCaddyfile(all []routes.Route) ([]byte, error) {
	cfg := a.Config()
	if cfg == nil || cfg.Ingress.Caddyfile == "" {
		return nil, errors.New("ingress.caddyfile is not configured")
	}
	base, err := os.ReadFile(cfg.Ingress.Caddyfile)
	if err != nil {
		return nil, err
	}
	rendered := routes.RenderCaddyfile(all)
	if rendered == "" {
		return base, nil
	}
	out := make([]byte, 0, len(base)+len(rendered)+2)
	out = append(out, base...)
	if len(base) > 0 && base[len(base)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, '\n')
	out = append(out, rendered...)
	return out, nil
}

// takeRoute applies a ClassRoutes record received from a cluster peer and
// schedules a debounced zero-downtime Caddy reload.
func (a *App) takeRoute(rec *contract.Record) {
	rt, err := contract.DecodeRoute(rec)
	if err != nil {
		a.log.Warn("routes: ignoring invalid cluster route record", "id", rec.ID, "err", err)
		return
	}
	a.routes.mu.Lock()
	a.ensureRoutesLocked()
	if rec.Deleted || rt == nil {
		delete(a.routes.items, rec.ID)
	} else {
		a.routes.items[rt.ID] = *rt
	}
	if err := a.saveRoutesLocked(); err != nil {
		a.log.Warn("routes: failed to persist synced routes.json", "err", err)
	}
	if a.routes.timer != nil {
		a.routes.timer.Stop()
	}
	a.routes.timer = time.AfterFunc(routeReloadDebounc, a.applySyncedRoutes)
	a.routes.mu.Unlock()
}

func (a *App) applySyncedRoutes() {
	all := a.ListRoutes()
	if err := routes.CheckHostConflicts(all); err != nil {
		a.log.Warn("routes: cluster route host conflict, skipping reload", "err", err)
		return
	}
	merged, err := a.composeCaddyfile(all)
	if err != nil {
		a.log.Warn("routes: cannot compose Caddyfile for synced routes", "err", err)
		return
	}
	if _, err := a.LoadIngress(merged, false); err != nil {
		a.log.Warn("routes: debounced reload of synced routes failed", "err", err)
	}
}

package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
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
//
// Two rules keep a gateway of a group in line with the records of the
// group, whatever arrives while a call runs:
//   - applyMu is held from the reading of the routes to the end of their
//     load. A load therefore never puts an older set in force after a newer
//     one: a route taken from another gateway while a call loads is loaded
//     by the debounced reload that follows the call.
//   - A change of this gateway is put into items and written as a record in
//     one step under mu, and a record taken from another gateway is not put
//     in as it came: under mu the gateway looks up the record that is the
//     state of the route at that moment (takeRoute).
//
// Lock order: applyMu, then mu. Neither is taken with a lock of the cluster
// node held.
type routeManager struct {
	applyMu sync.Mutex
	mu      sync.Mutex
	items   map[string]routes.Route
	loaded  bool
	timer   *time.Timer
}

// testRouteLoad, in tests, takes the place of the load into Caddy for the
// gateways it answers for (handled): a process runs one Caddy, so two
// gateways of one test cannot both load routes.
var testRouteLoad atomic.Pointer[func(a *App, all []routes.Route) (handled bool, err error)]

// testRoutePublish, in tests, runs before a route record is written to the
// group; its error is the error of the write.
var testRoutePublish atomic.Pointer[func(a *App, id string, deleted bool) error]

// loadRoutes puts the base Caddyfile with the routes all in force.
func (a *App) loadRoutes(all []routes.Route) (IngressReload, error) {
	if f := testRouteLoad.Load(); f != nil {
		if handled, err := (*f)(a, all); handled {
			return IngressReload{}, err
		}
	}
	merged, err := a.composeCaddyfile(all)
	if err != nil {
		return IngressReload{}, err
	}
	return a.LoadIngress(merged, false)
}

// publishRoute writes the record of a route to the group: the route, or
// with r nil its removal.
func (a *App) publishRoute(id string, r *routes.Route) error {
	if f := testRoutePublish.Load(); f != nil {
		if err := (*f)(a, id, r == nil); err != nil {
			return err
		}
	}
	if r == nil {
		_, err := a.Cluster.Publish(contract.ClassRoutes, id, nil, true, time.Now().Add(entryTombstoneKeep))
		return err
	}
	_, err := a.Cluster.Publish(contract.ClassRoutes, id, *r, false, time.Time{})
	return err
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
	a.routes.applyMu.Lock()
	defer a.routes.applyMu.Unlock()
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
	a.routes.mu.Unlock()

	res, err := a.loadRoutes(candidate)
	if err != nil {
		return res, err
	}

	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	a.routes.items[r.ID] = r
	if err := a.saveRoutesLocked(); err != nil {
		a.log.Error("routes: loaded in caddy, failed to persist routes.json", "id", r.ID, "err", err)
	}
	if a.Cluster != nil {
		if err := a.publishRoute(r.ID, &r); err != nil {
			a.log.Warn("routes: failed to publish route to cluster", "id", r.ID, "err", err)
		}
	}
	return res, nil
}

// DeleteRoute removes a declarative route, reloads Caddy, persists, and
// publishes a tombstone to the cluster.
func (a *App) DeleteRoute(ctx context.Context, id string) (IngressReload, error) {
	a.routes.applyMu.Lock()
	defer a.routes.applyMu.Unlock()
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
	a.routes.mu.Unlock()

	res, err := a.loadRoutes(candidate)
	if err != nil {
		return res, err
	}

	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	delete(a.routes.items, id)
	if err := a.saveRoutesLocked(); err != nil {
		a.log.Error("routes: removed in caddy, failed to persist routes.json", "id", id, "err", err)
	}
	if a.Cluster != nil {
		if err := a.publishRoute(id, nil); err != nil {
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

// takeRoute notes that another gateway wrote the record rec of a route and
// puts the state of that route in, then schedules a debounced zero-downtime
// Caddy reload.
//
// It does not put in rec as it came. Between the moment the node stored rec
// and this call, a call on this gateway may have written a later record of
// the same route (PutRoute, DeleteRoute): rec put in then would leave this
// gateway with the route of the other one while every record, and so the
// other gateway, says this gateway's. So it looks up the record that is the
// state now. When that one is this gateway's own, the route is in place: a
// change of this gateway goes into items and into its record in one step.
func (a *App) takeRoute(rec *contract.Record) {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	a.ensureRoutesLocked()
	if cur, err := a.Cluster.Get(contract.ClassRoutes, rec.ID); err != nil {
		a.log.Warn("routes: the record of a route is not read, taking the one that arrived", "id", rec.ID, "err", err)
	} else if cur != nil {
		if cur.Origin == a.Cluster.ID() {
			return
		}
		rec = cur
	}
	rt, err := contract.DecodeRoute(rec)
	if err != nil {
		a.log.Warn("routes: ignoring invalid cluster route record", "id", rec.ID, "err", err)
		return
	}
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
}

func (a *App) applySyncedRoutes() {
	a.routes.applyMu.Lock()
	defer a.routes.applyMu.Unlock()
	all := a.ListRoutes()
	if err := routes.CheckHostConflicts(all); err != nil {
		a.log.Warn("routes: cluster route host conflict, skipping reload", "err", err)
		return
	}
	if _, err := a.loadRoutes(all); err != nil {
		a.log.Warn("routes: debounced reload of synced routes failed", "err", err)
	}
}

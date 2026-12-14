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
	"github.com/deutschland-schild/schild/gateway/internal/ratelog"
)

const (
	routesFileName     = "routes.json"
	routeReloadDebounc = 150 * time.Millisecond
	// routesSendEvery is how often a gateway of a group looks for routes
	// whose record it still has to write (sendRoutes).
	routesSendEvery = time.Second
	// markRoutesUnsent is the note of these routes in cluster.db: a JSON
	// list of route ids.
	markRoutesUnsent = "routes_unsent"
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
	// unsent names the routes of this gateway that the group does not know
	// as this gateway holds them: the write of the record failed. The
	// route, or its removal, is in force here and in routes.json; the
	// record is written again until it succeeds (sendRoutes), also after a
	// restart (markRoutesUnsent). nil: not read yet.
	unsent map[string]bool
	// handedOver: since its start this gateway looked, in step with its
	// group, for routes it holds and the group has no record of.
	handedOver bool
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

// unsentRoutesLocked returns the routes whose record is still to be
// written, read from the note in cluster.db at the first call. Called with
// routes.mu held, on a gateway of a group.
func (a *App) unsentRoutesLocked() map[string]bool {
	if a.routes.unsent == nil {
		a.routes.unsent = map[string]bool{}
		var ids []string
		if raw := a.Cluster.Mark(markRoutesUnsent); raw != "" && json.Unmarshal([]byte(raw), &ids) == nil {
			for _, id := range ids {
				a.routes.unsent[id] = true
			}
		}
	}
	return a.routes.unsent
}

// saveUnsentRoutesLocked writes the note of the unsent routes.
func (a *App) saveUnsentRoutesLocked() {
	ids := make([]string, 0, len(a.routes.unsent))
	for id := range a.routes.unsent {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	raw, err := json.Marshal(ids)
	if err == nil {
		err = a.Cluster.SetMark(markRoutesUnsent, string(raw))
	}
	if err != nil {
		a.log.Warn("routes: the note of the routes still to be written to the group is not stored; a restart before they are written leaves them on this gateway only", "err", err)
	}
}

// writeRouteLocked writes the record of the route id as this gateway holds
// it, the route or its removal, and notes the route as unsent when the
// write fails. Called with routes.mu held, on a gateway of a group.
func (a *App) writeRouteLocked(id string) error {
	var err error
	if r, ok := a.routes.items[id]; ok {
		err = a.publishRoute(id, &r)
	} else {
		err = a.publishRoute(id, nil)
	}
	unsent := a.unsentRoutesLocked()
	if (err != nil) != unsent[id] {
		if err != nil {
			unsent[id] = true
		} else {
			delete(unsent, id)
		}
		a.saveUnsentRoutesLocked()
	}
	return err
}

// sendRoutes writes the records this gateway still owes its group.
//
// Of a route whose record failed when it was set, changed or removed here:
// the answer to the call said that the route holds, and it does on this
// gateway; without this the other gateways never got it.
//
// And of a route this gateway holds and the group has no record of: a
// gateway that used the route API alone and then got a group, or one whose
// cluster directory is new. It hands these over once it is in step, as it
// does with its settings and certificates. Before that it does not know
// what the group holds: by then the records of the group are in its store
// and their routes in its routes.json, so a route both held is the group's
// and has a record, and only what the group lacks is written.
func (a *App) sendRoutes() {
	node := a.Cluster
	if node == nil || node.Removed() {
		return
	}
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	a.ensureRoutesLocked()
	unsent := a.unsentRoutesLocked()
	if !a.routes.handedOver && node.Synced() {
		looked, found := true, 0
		for id := range a.routes.items {
			rec, err := node.Get(contract.ClassRoutes, id)
			switch {
			case err != nil:
				looked = false
			case rec == nil && !unsent[id]:
				unsent[id] = true
				found++
			}
		}
		if found > 0 {
			a.saveUnsentRoutesLocked()
			a.log.Info("routes: this gateway holds routes the group has no record of, handing them over", "routes", found)
		}
		a.routes.handedOver = looked
	}
	if len(unsent) == 0 {
		return
	}
	ids := make([]string, 0, len(unsent))
	for id := range unsent {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := a.writeRouteLocked(id); err != nil {
			ratelog.Warn(a.log, "routes: the record of a route is not written to the group, trying again", "id", id, "err", err)
		}
	}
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
		if err := a.writeRouteLocked(r.ID); err != nil {
			a.log.Warn("routes: failed to publish route to cluster, trying again", "id", r.ID, "err", err)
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
		if err := a.writeRouteLocked(id); err != nil {
			a.log.Warn("routes: failed to publish route deletion to cluster, trying again", "id", id, "err", err)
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
// (A change whose record failed is the exception, see below.)
func (a *App) takeRoute(rec *contract.Record) {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	a.ensureRoutesLocked()
	if a.unsentRoutesLocked()[rec.ID] {
		// A change made here has not left yet: it is not taken back. Its
		// record is written later than this one and decides for the group.
		return
	}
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

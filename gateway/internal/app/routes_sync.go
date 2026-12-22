package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
)

// publishRoute writes the record of a route to the group: the route, or
// with r nil its removal. Both are records as contracts/cluster.md section
// 4a has them, so that every reader takes them (contract.DecodeRoute): a
// route has no expires and its data is the route, and a removal has no
// data and an expires contract.RouteTombstoneKeep after the wall part of
// its own clock.
func (a *App) publishRoute(id string, r *routes.Route) (*contract.Record, error) {
	if f := testRoutePublish.Load(); f != nil {
		if err := (*f)(a, id, r == nil); err != nil {
			return nil, err
		}
	}
	if r == nil {
		return a.Cluster.PublishRemoval(contract.ClassRoutes, id, contract.RouteTombstoneKeep)
	}
	return a.Cluster.Publish(contract.ClassRoutes, id, *r, false, time.Time{})
}

// handOverRoute writes the record of a route the group has no record of,
// and returns cluster.ErrHeld when it has one.
func (a *App) handOverRoute(r routes.Route) (*contract.Record, error) {
	if f := testRoutePublish.Load(); f != nil {
		if err := (*f)(a, r.ID, false); err != nil {
			return nil, err
		}
	}
	return a.Cluster.PublishNew(contract.ClassRoutes, r.ID, r)
}

// resolveRoutes decides which of the routes are loaded (point 6 at the top
// of routes.go): in the order of their records, a route is loaded unless a
// route before it that is loaded has one of its hosts.
func resolveRoutes(items map[string]routes.Route, order map[string]routeOrder) (load []routes.Route, lost map[string]RouteConflict) {
	ids := routesInOrder(items, order)
	owner := map[string]string{}
	load = make([]routes.Route, 0, len(ids))
	for _, id := range ids {
		r := items[id]
		var c *RouteConflict
		for _, h := range r.Hosts {
			if by, ok := owner[h]; ok {
				c = &RouteConflict{ID: id, Host: h, HeldBy: by}
				break
			}
		}
		if c != nil {
			if lost == nil {
				lost = map[string]RouteConflict{}
			}
			lost[id] = *c
			continue
		}
		for _, h := range r.Hosts {
			owner[h] = id
		}
		load = append(load, r)
	}
	return load, lost
}

// routesInOrder is the ids of items in the order of their records, routes
// without a record last, by id.
func routesInOrder(items map[string]routes.Route, order map[string]routeOrder) []string {
	ids := make([]string, 0, len(items))
	for id := range items {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		x, y := order[ids[i]], order[ids[j]]
		switch {
		case (x.hlc == 0) != (y.hlc == 0):
			return y.hlc == 0
		case x.hlc != y.hlc:
			return x.hlc < y.hlc
		case x.origin != y.origin:
			return x.origin < y.origin
		}
		return ids[i] < ids[j]
	})
	return ids
}

// sharedHostLocked names another route of the view that has a host of r.
func (a *App) sharedHostLocked(r routes.Route) error {
	hosts := make(map[string]bool, len(r.Hosts))
	for _, h := range r.Hosts {
		hosts[h] = true
	}
	ids := make([]string, 0, len(a.routes.items))
	for id := range a.routes.items {
		if id != r.ID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, h := range a.routes.items[id].Hosts {
			if hosts[h] {
				return &RouteError{Code: RouteHostTaken, Err: fmt.Errorf("host %q is claimed by both route %q and %q; a host belongs to one route", h, id, r.ID)}
			}
		}
	}
	return nil
}

// putRouteRecordLocked puts the record that is the state of a route into
// the view and reports whether the view changed. What this gateway held of
// a route it was still to hand over is kept: the group's stands.
func (a *App) putRouteRecordLocked(rec *contract.Record) (changed bool) {
	rt, err := contract.DecodeRoute(rec)
	if err != nil {
		ratelog.Warn(a.log, "routes: the record of a route is not valid, the route stays as this gateway holds it", "id", rec.ID, "err", err)
		return false
	}
	if left, dropped := withoutInvalid(a.routes.invalid, rec.ID); len(dropped) > 0 {
		// The group's stands, also against a row of routes.json with this id
		// that this build does not take.
		for _, x := range dropped {
			if err := a.Cluster.Keep(contract.ClassRoutes+"/"+rec.ID, x.raw); err != nil {
				a.log.Error("routes: a route of routes.json that does not keep the bounds of a route is replaced by the record of the group, and no copy of it could be kept in cluster.db (table replaced)", "id", rec.ID, "route", string(x.raw), "err", err)
			}
		}
		a.routes.invalid, a.routes.fileStale = left, true
	}
	old, had := a.routes.items[rec.ID]
	if a.routes.handover[rec.ID] {
		if had && (rt == nil || !reflect.DeepEqual(old, *rt)) {
			a.keepRouteLocked(old, "the group holds a record of this id")
		}
		a.setRouteHandoverLocked(rec.ID, false)
	}
	if rec.Deleted || rt == nil {
		delete(a.routes.order, rec.ID)
		if !had {
			return false
		}
		delete(a.routes.items, rec.ID)
		a.routes.gen++
		return true
	}
	o := routeOrder{hlc: rec.HLC, origin: rec.Origin}
	if had && reflect.DeepEqual(old, *rt) && a.routes.order[rec.ID] == o {
		return false
	}
	a.routes.items[rec.ID], a.routes.order[rec.ID] = *rt, o
	a.routes.gen++
	return true
}

// keepRouteLocked stores a route this gateway gives up in cluster.db (table
// replaced) and names it in the log.
func (a *App) keepRouteLocked(r routes.Route, why string) {
	raw, err := json.Marshal(r)
	if err == nil {
		err = a.Cluster.Keep(contract.ClassRoutes+"/"+r.ID, raw)
	}
	if err != nil {
		a.log.Error("routes: this gateway gives up a route it held and could not keep a copy of it in cluster.db (table replaced)", "id", r.ID, "why", why, "route", string(raw), "err", err)
		return
	}
	a.log.Warn("routes: this gateway gives up a route it held; a copy is in cluster.db (table replaced)", "id", r.ID, "why", why)
}

// takeRoute notes that another gateway wrote the record rec of a route. It
// does not put in rec as it came: it puts in the record that is the state
// of the route at that moment, which may be a later one of this gateway or
// of a third. Then it schedules the load.
func (a *App) takeRoute(rec *contract.Record) {
	if f := testRouteTake.Load(); f != nil {
		(*f)(a, rec.ID, false)
		defer (*f)(a, rec.ID, true)
	}
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	if err := a.ensureRoutesLocked(); err != nil {
		ratelog.Error(a.log, "routes: a record of the group is not put in: "+err.Error())
		return
	}
	cur, err := a.Cluster.Get(contract.ClassRoutes, rec.ID)
	if err != nil || cur == nil {
		// The look compares the view with the records.
		a.routes.stale = true
		if err != nil {
			ratelog.Warn(a.log, "routes: the record of a route is not read, trying again", "id", rec.ID, "err", err)
		}
		return
	}
	if !a.putRouteRecordLocked(cur) {
		return
	}
	if err := a.saveRoutesLocked(); err != nil {
		ratelog.Warn(a.log, "routes: routes.json is not written, trying again", "err", err)
	}
	a.scheduleLoadLocked()
}

// rebuildRoutesLocked builds the view from the records that are the state
// of the class (points 1, 4 and 5 at the top of routes.go) and reports
// whether it changed.
func (a *App) rebuildRoutesLocked(node *cluster.Node) (changed bool, err error) {
	recs, err := node.State(contract.ClassRoutes)
	if err != nil {
		return false, err
	}
	known := make(map[string]bool, len(recs))
	for _, rec := range recs {
		known[rec.ID] = true
		if a.putRouteRecordLocked(rec) {
			changed = true
		}
	}
	if a.routes.handoverErr != nil {
		// Without the list nobody knows which routes are this gateway's own.
		a.readRouteHandoverLocked()
		if a.routes.handoverErr != nil {
			ratelog.Error(a.log, "routes: the list of the routes to hand over cannot be read. Until it can, this gateway hands no route over and gives none up. Repair the file, or remove it: the gateway then takes every route it holds without a record for one of its own",
				"file", a.routesHandoverPath(), "err", a.routes.handoverErr)
			return changed, nil
		}
	}
	if !node.Synced() {
		// Before it is in step this gateway does not know what the group
		// holds: it hands nothing over and gives nothing up.
		return changed, nil
	}
	if !a.routes.inStepSeen {
		a.noteInStepRoutesLocked(node, known)
	}
	for id, r := range a.routes.items {
		if known[id] || a.routes.handover[id] {
			continue
		}
		a.keepRouteLocked(r, "the group holds no record of it, and it is no route this gateway set before it had a group")
		delete(a.routes.items, id)
		delete(a.routes.order, id)
		a.routes.gen++
		changed = true
	}
	return changed, nil
}

// noteInStepRoutesLocked sets up the list of the handover when this gateway
// first looks at its routes in step with its group (points 4 and 5 at the top
// of routes.go).
func (a *App) noteInStepRoutesLocked(node *cluster.Node, known map[string]bool) {
	a.routes.inStepSeen = true
	switch {
	case node.TakesGroupState():
		// Away too long, and a member brought it in step: the routes of
		// the group, whole.
		for id := range a.routes.handover {
			a.setRouteHandoverLocked(id, false)
		}
	case node.Stale():
		// Every gateway was away as long: a new group, and each hands
		// over what it holds.
		for id := range a.routes.items {
			if !known[id] {
				a.setRouteHandoverLocked(id, true)
			}
		}
	}
}

// handOverRoutesLocked writes the records of the routes this gateway held
// before it had a group, each only when the group has no record of its id.
// Called on a gateway that is in step.
//
// A write that fails does not end the look: the routes behind it are
// written, and the next look starts behind the last route that failed. So
// one route that cannot be written for good does not hold up the others,
// with more routes than one look takes or with fewer.
func (a *App) handOverRoutesLocked(now time.Time) {
	if len(a.routes.handover) == 0 || a.routes.handoverErr != nil || now.Before(a.routes.handoverNext) {
		return
	}
	ids := a.handoverBatchLocked()
	written, failed := 0, 0
	for _, id := range ids {
		if failed >= routesHandoverFailsPerLook {
			break
		}
		r, ok := a.routes.items[id]
		if !ok {
			a.setRouteHandoverLocked(id, false)
			continue
		}
		if note, ok := a.routes.cancelled[id]; ok {
			// applyRouteCancelsLocked took the route the note names off the
			// list. This one has the id and other values: it was set later,
			// without a group, and the note is not about it.
			if note == routeNote(r) {
				a.applyRouteCancelsLocked()
				continue
			}
			if err := a.Cluster.ForgetCancelled(contract.ClassRoutes, id); err != nil {
				failed++
				a.routes.handoverAfter = id
				ratelog.Warn(a.log, "routes: the note of a removed route is not taken out of cluster.db, so the route set later with its id is not handed over yet; trying again", "id", id, "err", err)
				continue
			}
			delete(a.routes.cancelled, id)
		}
		rec, err := a.handOverRoute(r)
		switch {
		case err == nil:
			a.routes.order[id] = routeOrder{hlc: rec.HLC, origin: rec.Origin}
			a.routes.gen++
			a.routes.fileStale = true // the order of the file
			a.setRouteHandoverLocked(id, false)
			written++
			continue
		case errors.Is(err, cluster.ErrHeld):
			// The group got a record of the id in the meantime: the look
			// puts that one in and ends the handover of this route.
			a.routes.stale = true
			continue
		}
		failed++
		a.routes.handoverAfter = id
		ratelog.Warn(a.log, "routes: a route this gateway held before it had a group is not handed over, trying again", "id", id, "err", err)
	}
	switch {
	case failed == 0:
		a.routes.handoverFails, a.routes.handoverAfter = 0, ""
	case written > 0:
		a.routes.handoverFails = 1
	default:
		a.routes.handoverFails++
	}
	if failed > 0 {
		a.routes.handoverNext = now.Add(routeRetryWait(a.routes.handoverFails))
	}
	if written > 0 {
		a.log.Info("routes: this gateway handed over routes it held before it had a group", "routes", written, "left", len(a.routes.handover))
	}
}

// handoverBatchLocked is the ids of the handover to write in this look: at
// most routesHandoverPerLook, from the first id behind the one that failed
// last, around the sorted list.
func (a *App) handoverBatchLocked() []string {
	ids := make([]string, 0, len(a.routes.handover))
	for id := range a.routes.handover {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	from := sort.SearchStrings(ids, a.routes.handoverAfter)
	if from < len(ids) && ids[from] == a.routes.handoverAfter {
		from++
	}
	ids = append(ids[from:len(ids):len(ids)], ids[:from]...)
	if len(ids) > routesHandoverPerLook {
		ids = ids[:routesHandoverPerLook]
	}
	return ids
}

// syncGroupRoutesLocked rebuilds the view when the records of the group may
// have changed and hands over the routes this gateway held before it had a
// group. Called with mu held.
func (a *App) syncGroupRoutesLocked(node *cluster.Node, now time.Time) {
	gen := node.StoreGen()
	inStep := node.Synced()
	if a.routes.stale || !a.routes.compared || gen != a.routes.seenGen || now.Sub(a.routes.comparedAt) >= routesCompareEvery || (inStep && !a.routes.inStepSeen) {
		changed, err := a.rebuildRoutesLocked(node)
		if err != nil {
			a.routes.stale = true
			ratelog.Warn(a.log, "routes: the records of the routes are not read, trying again", "err", err)
		} else {
			a.routes.stale, a.routes.compared, a.routes.seenGen, a.routes.comparedAt = false, true, gen, now
		}
		if changed {
			a.routes.fileStale = true
		}
	}
	if inStep && a.routes.inStepSeen {
		a.handOverRoutesLocked(now)
	}
}

// saveStaleRouteFilesLocked writes the view and the handover list when they
// are behind, and drops the notes of removed routes once both are written.
// Called with mu held.
func (a *App) saveStaleRouteFilesLocked() {
	if a.routes.fileStale {
		if err := a.saveRoutesLocked(); err != nil {
			ratelog.Warn(a.log, "routes: routes.json is not written, trying again", "err", err)
		}
	}
	if a.routes.handoverStale {
		a.saveRouteHandoverLocked()
	}
	if node := a.Cluster; node != nil {
		a.forgetRouteCancelsLocked(node)
	}
}

// syncRoutes is the look of every second: it builds the view from the
// records of the group when they may have changed, hands over what this
// gateway held before it had a group, writes the files that are behind and
// loads the view when it is not what runs.
func (a *App) syncRoutes() {
	now := time.Now()
	a.routes.mu.Lock()
	if err := a.ensureRoutesLocked(); err != nil {
		a.routes.mu.Unlock()
		ratelog.Error(a.log, "routes: "+err.Error())
		return
	}
	if node := a.Cluster; node != nil && !node.Removed() {
		a.syncGroupRoutesLocked(node, now)
	}
	a.saveStaleRouteFilesLocked()
	if a.routes.replaced.Swap(false) {
		a.routes.loadKnown = false
	}
	a.knowLoadLocked()
	load := (!a.routes.loadedOK || a.routes.loadedGen != a.routes.gen) && a.routes.waitingSince.IsZero() && !now.Before(a.routes.loadNext)
	a.routes.mu.Unlock()
	if load {
		a.applyRoutes()
	}
}

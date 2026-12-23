package impl

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
)

// publishRoute writes the record of a route to the group: the route, or
// with r nil its removal. Both are records as contracts/cluster.md section
// 4a has them, so that every reader takes them (contract.DecodeRoute): a
// route has no expires and its data is the route, and a removal has no
// data and an expires contract.RouteTombstoneKeep after the wall part of
// its own clock.
func (m *DynamicRoutesState) publishRoute(id string, r *routes.Route) (*contract.Record, error) {
	if f := testRoutePublish.Load(); f != nil {
		if err := (*f)(m.core.DataDir, id, r == nil); err != nil {
			return nil, err
		}
	}
	if r == nil {
		return m.groupRoutes().PublishRemoval(id)
	}
	return m.groupRoutes().Publish(*r)
}

// handOverRoute writes the record of a route the group has no record of,
// and returns cluster.ErrHeld when it has one.
func (m *DynamicRoutesState) handOverRoute(r routes.Route) (*contract.Record, error) {
	if f := testRoutePublish.Load(); f != nil {
		if err := (*f)(m.core.DataDir, r.ID, false); err != nil {
			return nil, err
		}
	}
	return m.groupRoutes().PublishNew(r)
}

// resolveRoutes decides which of the routes are loaded (point 6 at the top
// of dynamic_routes_state.go): in the order of their records, a route is loaded unless a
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
func (m *DynamicRoutesState) sharedHostLocked(r routes.Route) error {
	hosts := make(map[string]bool, len(r.Hosts))
	for _, h := range r.Hosts {
		hosts[h] = true
	}
	ids := make([]string, 0, len(m.view))
	for id := range m.view {
		if id != r.ID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, h := range m.view[id].Hosts {
			if hosts[h] {
				return &routeError{refusal: dynamic_routes.ErrHostTaken, cause: fmt.Errorf("host %q is claimed by both route %q and %q; a host belongs to one route", h, id, r.ID)}
			}
		}
	}
	return nil
}

// putRouteRecordLocked puts the record that is the state of a route into
// the view and reports whether the view changed. What this gateway held of
// a route it was still to hand over is kept: the group's stands.
func (m *DynamicRoutesState) putRouteRecordLocked(rec *contract.Record) (changed bool) {
	rt, err := contract.DecodeRoute(rec)
	if err != nil {
		ratelog.Warn(m.core.Log, "routes: the record of a route is not valid, the route stays as this gateway holds it", "id", rec.ID, "err", err)
		return false
	}
	if left, dropped := withoutInvalid(m.invalid, rec.ID); len(dropped) > 0 {
		// The group's stands, also against a row of routes.json with this id
		// that this build does not take.
		for _, x := range dropped {
			if err := m.groupRoutes().Keep(rec.ID, x.raw); err != nil {
				m.core.Log.Error("routes: a route of routes.json that does not keep the bounds of a route is replaced by the record of the group, and no copy of it could be kept in cluster.db (table replaced)", "id", rec.ID, "route", string(x.raw), "err", err)
			}
		}
		m.invalid, m.fileStale = left, true
	}
	old, had := m.view[rec.ID]
	if m.handover[rec.ID] {
		if had && (rt == nil || !reflect.DeepEqual(old, *rt)) {
			m.keepRouteLocked(old, "the group holds a record of this id")
		}
		m.setRouteHandoverLocked(rec.ID, false)
	}
	if rec.Deleted || rt == nil {
		delete(m.order, rec.ID)
		if !had {
			return false
		}
		delete(m.view, rec.ID)
		m.viewVersion++
		return true
	}
	o := routeOrder{hlc: rec.HLC, origin: rec.Origin}
	if had && reflect.DeepEqual(old, *rt) && m.order[rec.ID] == o {
		return false
	}
	m.view[rec.ID], m.order[rec.ID] = *rt, o
	m.viewVersion++
	return true
}

// keepRouteLocked stores a route this gateway gives up in cluster.db (table
// replaced) and names it in the log.
func (m *DynamicRoutesState) keepRouteLocked(r routes.Route, why string) {
	raw, err := json.Marshal(r)
	if err == nil {
		err = m.groupRoutes().Keep(r.ID, raw)
	}
	if err != nil {
		m.core.Log.Error("routes: this gateway gives up a route it held and could not keep a copy of it in cluster.db (table replaced)", "id", r.ID, "why", why, "route", string(raw), "err", err)
		return
	}
	m.core.Log.Warn("routes: this gateway gives up a route it held; a copy is in cluster.db (table replaced)", "id", r.ID, "why", why)
}

// TakeGroupRoute notes that another gateway wrote the record rec of a route. It
// does not put in rec as it came: it puts in the record that is the state
// of the route at that moment, which may be a later one of this gateway or
// of a third. Then it schedules the load.
func (m *DynamicRoutesState) TakeGroupRoute(rec *contract.Record) {
	if f := testRouteTake.Load(); f != nil {
		(*f)(m.core.DataDir, rec.ID, false)
		defer (*f)(m.core.DataDir, rec.ID, true)
	}
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	if err := m.ensureRoutesLocked(); err != nil {
		ratelog.Error(m.core.Log, "routes: a record of the group is not put in: "+err.Error())
		return
	}
	cur, err := m.groupRoutes().Get(rec.ID)
	if err != nil || cur == nil {
		// The look compares the view with the records.
		m.stale = true
		if err != nil {
			ratelog.Warn(m.core.Log, "routes: the record of a route is not read, trying again", "id", rec.ID, "err", err)
		}
		return
	}
	if !m.putRouteRecordLocked(cur) {
		return
	}
	if err := m.saveRoutesLocked(); err != nil {
		ratelog.Warn(m.core.Log, "routes: routes.json is not written, trying again", "err", err)
	}
	m.scheduleLoadLocked()
}

// rebuildRoutesLocked builds the view from the records that are the state
// of the class (points 1, 4 and 5 at the top of dynamic_routes_state.go) and reports
// whether it changed.
func (m *DynamicRoutesState) rebuildRoutesLocked(node cluster.GroupRoutes) (changed bool, err error) {
	recs, err := node.State()
	if err != nil {
		return false, err
	}
	known := make(map[string]bool, len(recs))
	for _, rec := range recs {
		known[rec.ID] = true
		if m.putRouteRecordLocked(rec) {
			changed = true
		}
	}
	if m.handoverErr != nil {
		// Without the list nobody knows which routes are this gateway's own.
		m.readRouteHandoverLocked()
		if m.handoverErr != nil {
			ratelog.Error(m.core.Log, "routes: the list of the routes to hand over cannot be read. Until it can, this gateway hands no route over and gives none up. Repair the file, or remove it: the gateway then takes every route it holds without a record for one of its own",
				"file", m.routesHandoverPath(), "err", m.handoverErr)
			return changed, nil
		}
	}
	if !node.Synced() {
		// Before it is in step this gateway does not know what the group
		// holds: it hands nothing over and gives nothing up.
		return changed, nil
	}
	if !m.inStepSeen {
		m.noteInStepRoutesLocked(node, known)
	}
	for id, r := range m.view {
		if known[id] || m.handover[id] {
			continue
		}
		m.keepRouteLocked(r, "the group holds no record of it, and it is no route this gateway set before it had a group")
		delete(m.view, id)
		delete(m.order, id)
		m.viewVersion++
		changed = true
	}
	return changed, nil
}

// noteInStepRoutesLocked sets up the list of the handover when this gateway
// first looks at its routes in step with its group (points 4 and 5 at the top
// of dynamic_routes_state.go).
func (m *DynamicRoutesState) noteInStepRoutesLocked(node cluster.GroupRoutes, known map[string]bool) {
	m.inStepSeen = true
	switch {
	case node.TakesGroupState():
		// Away too long, and a member brought it in step: the routes of
		// the group, whole.
		for id := range m.handover {
			m.setRouteHandoverLocked(id, false)
		}
	case node.Stale():
		// Every gateway was away as long: a new group, and each hands
		// over what it holds.
		for id := range m.view {
			if !known[id] {
				m.setRouteHandoverLocked(id, true)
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
func (m *DynamicRoutesState) handOverRoutesLocked(now time.Time) {
	if len(m.handover) == 0 || m.handoverErr != nil || now.Before(m.handoverNext) {
		return
	}
	ids := m.handoverBatchLocked()
	written, failed := 0, 0
	for _, id := range ids {
		if failed >= routesHandoverFailsPerLook {
			break
		}
		r, ok := m.view[id]
		if !ok {
			m.setRouteHandoverLocked(id, false)
			continue
		}
		if note, ok := m.cancelled[id]; ok {
			// applyRouteCancelsLocked took the route the note names off the
			// list. This one has the id and other values: it was set later,
			// without a group, and the note is not about it.
			if note == routeNote(r) {
				m.applyRouteCancelsLocked()
				continue
			}
			if err := m.groupRoutes().ForgetCancelled(id); err != nil {
				failed++
				m.handoverAfter = id
				ratelog.Warn(m.core.Log, "routes: the note of a removed route is not taken out of cluster.db, so the route set later with its id is not handed over yet; trying again", "id", id, "err", err)
				continue
			}
			delete(m.cancelled, id)
		}
		rec, err := m.handOverRoute(r)
		switch {
		case err == nil:
			m.order[id] = routeOrder{hlc: rec.HLC, origin: rec.Origin}
			m.viewVersion++
			m.fileStale = true // the order of the file
			m.setRouteHandoverLocked(id, false)
			written++
			continue
		case errors.Is(err, cluster.ErrHeld):
			// The group got a record of the id in the meantime: the look
			// puts that one in and ends the handover of this route.
			m.stale = true
			continue
		}
		failed++
		m.handoverAfter = id
		ratelog.Warn(m.core.Log, "routes: a route this gateway held before it had a group is not handed over, trying again", "id", id, "err", err)
	}
	switch {
	case failed == 0:
		m.handoverFails, m.handoverAfter = 0, ""
	case written > 0:
		m.handoverFails = 1
	default:
		m.handoverFails++
	}
	if failed > 0 {
		m.handoverNext = now.Add(routeRetryWait(m.handoverFails))
	}
	if written > 0 {
		m.core.Log.Info("routes: this gateway handed over routes it held before it had a group", "routes", written, "left", len(m.handover))
	}
}

// handoverBatchLocked is the ids of the handover to write in this look: at
// most routesHandoverPerLook, from the first id behind the one that failed
// last, around the sorted list.
func (m *DynamicRoutesState) handoverBatchLocked() []string {
	ids := make([]string, 0, len(m.handover))
	for id := range m.handover {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	from := sort.SearchStrings(ids, m.handoverAfter)
	if from < len(ids) && ids[from] == m.handoverAfter {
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
// group. Called with viewLock held.
func (m *DynamicRoutesState) syncGroupRoutesLocked(node cluster.GroupRoutes, now time.Time) {
	gen := node.Gen()
	inStep := node.Synced()
	if m.stale || !m.compared || gen != m.seenGen || now.Sub(m.comparedAt) >= routesCompareEvery || (inStep && !m.inStepSeen) {
		changed, err := m.rebuildRoutesLocked(node)
		if err != nil {
			m.stale = true
			ratelog.Warn(m.core.Log, "routes: the records of the routes are not read, trying again", "err", err)
		} else {
			m.stale, m.compared, m.seenGen, m.comparedAt = false, true, gen, now
		}
		if changed {
			m.fileStale = true
		}
	}
	if inStep && m.inStepSeen {
		m.handOverRoutesLocked(now)
	}
}

// saveStaleRouteFilesLocked writes the view and the handover list when they
// are behind, and drops the notes of removed routes once both are written.
// Called with viewLock held.
func (m *DynamicRoutesState) saveStaleRouteFilesLocked() {
	if m.fileStale {
		if err := m.saveRoutesLocked(); err != nil {
			ratelog.Warn(m.core.Log, "routes: routes.json is not written, trying again", "err", err)
		}
	}
	if m.handoverStale {
		m.saveRouteHandoverLocked()
	}
	if node := m.groupRoutes(); node != nil {
		m.forgetRouteCancelsLocked(node)
	}
}

// look is the look of every second: it builds the view from the records of
// the group when they may have changed, hands over what this gateway held
// before it had a group and writes the files that are behind. load: the view is
// not what runs, and applyRoutes is due.
func (m *DynamicRoutesState) look() (load bool) {
	now := time.Now()
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	if err := m.ensureRoutesLocked(); err != nil {
		ratelog.Error(m.core.Log, "routes: "+err.Error())
		return false
	}
	if node := m.groupRoutes(); node != nil && !node.Removed() {
		m.syncGroupRoutesLocked(node, now)
	}
	m.saveStaleRouteFilesLocked()
	m.knowLoadLocked()
	return (!m.loadedOK || m.loadedVersion != m.viewVersion) && m.waitingSince.IsZero() && !now.Before(m.loadNext)
}

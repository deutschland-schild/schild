package impl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// ensureRoutesLocked reads the routes, the list of the handover and the notes of the
// routes that were removed before their handover, once. What is there and cannot be
// read is an error, and the next call reads again: the view is never taken for empty
// then.
func (m *DynamicRoutesState) ensureRoutesLocked() error {
	if m.loaded {
		return nil
	}
	rows, err := readStoredRoutes(m.database)
	if err != nil {
		return &routeError{refusal: dynamic_routes.ErrUnreadable, cause: fmt.Errorf("the routes of this gateway cannot be read: %w. Repair the row, or remove it: a gateway of a group takes its routes from the group again", err)}
	}
	items, handover := map[string]routes.Route{}, map[string]bool{}
	var invalid []store.DynamicRoute
	for _, row := range rows {
		if row.breaksBounds != nil {
			// Not left out: the next write of the table would drop it for good.
			invalid = append(invalid, row.stored)
			m.core.Log.Warn("routes: a stored route does not keep the bounds of a route. It is not loaded and not handed over, and it stays stored as it is. Set the route again within the bounds (PUT /routes/{id}), or remove it (DELETE /routes/{id})",
				"id", row.stored.ID, "err", row.breaksBounds)
			continue
		}
		items[row.stored.ID] = row.route
		m.warnWithoutSchildLocked(row.route)
		if row.stored.HandOver {
			handover[row.stored.ID] = true
		}
	}
	cancelled := map[string]string{}
	if group := m.groupRoutes(); group != nil {
		notes, err := group.CancelledNew()
		if err != nil {
			// Without the notes a route that was removed could be handed over.
			return &routeError{refusal: dynamic_routes.ErrUnreadable, cause: fmt.Errorf("the routes of this gateway cannot be read: the notes of the removed routes in cluster.db: %w", err)}
		}
		cancelled = notes
	}
	m.view, m.order, m.invalid, m.handover, m.cancelled, m.loaded = items, map[string]routeOrder{}, invalid, handover, cancelled, true
	m.viewVersion++
	m.applyRouteCancelsLocked()
	return nil
}

// warnWithoutSchildLocked names a route this gateway holds and never loads (point 9 at the
// top of dynamic_routes_state.go).
func (m *DynamicRoutesState) warnWithoutSchildLocked(r routes.Route) {
	if !r.SchildOn() {
		m.core.Log.Warn("routes: a route is held and not loaded, it says schild: false. Only a site block of the Caddyfile can leave a website without schild, with `schild off`. Set the route again without this field (PUT /routes/{id}), or remove it (DELETE /routes/{id})", "id", r.ID)
	}
}

// storedRoute is a row of the table. breaksBounds says why route is not to be used: it does
// not keep the bounds of this build.
type storedRoute struct {
	stored       store.DynamicRoute
	route        routes.Route
	breaksBounds error
}

// readStoredRoutes returns the routes in the order of their records. One that is no JSON is
// an error for all: nobody knows which host it has.
func readStoredRoutes(database *store.Store) ([]storedRoute, error) {
	stored, err := database.DynamicRoutes(context.Background())
	if err != nil {
		return nil, fmt.Errorf("table dynamic_routes of schild.db: %w", err)
	}
	rows := make([]storedRoute, 0, len(stored))
	for _, r := range stored {
		row := storedRoute{stored: r}
		if err := json.Unmarshal(r.Route, &row.route); err != nil {
			return nil, fmt.Errorf("table dynamic_routes of schild.db: route %q: %w", r.ID, err)
		}
		row.breaksBounds = row.route.Validate()
		if row.breaksBounds == nil && row.route.ID != r.ID {
			row.breaksBounds = fmt.Errorf("its JSON has the id %q", row.route.ID)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// routeNote identifies a route in the note of its removal before the
// handover: the SHA-256 of its JSON. A route set later with the same id and
// other values is another route, and the note does not remove it.
func routeNote(r routes.Route) string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// applyRouteCancelsLocked takes off the view and off the list of the
// handover every route whose removal is noted in cluster.db and that
// schild.db still holds: the call that removed it stored the note and could not
// write the table, or the gateway stopped between the two.
func (m *DynamicRoutesState) applyRouteCancelsLocked() {
	for id, note := range m.cancelled {
		r, ok := m.view[id]
		if !ok || !m.handover[id] || routeNote(r) != note {
			continue
		}
		delete(m.view, id)
		delete(m.order, id)
		m.setRouteHandoverLocked(id, false)
		m.viewVersion++
		m.core.Log.Info("routes: a route that a call removed before this gateway handed it over is taken out of schild.db now; only cluster.db held the removal", "id", id)
	}
}

// forgetRouteCancelsLocked removes the notes of cluster.db once the table is
// written without the routes they name: from then on it says what the notes said.
func (m *DynamicRoutesState) forgetRouteCancelsLocked(node cluster.GroupRoutes) {
	if len(m.cancelled) == 0 || m.tableStale {
		return
	}
	for id := range m.cancelled {
		if err := node.ForgetCancelled(id); err != nil {
			ratelog.Warn(m.core.Log, "routes: the note of a removed route is not taken out of cluster.db, trying again", "id", id, "err", err)
			return
		}
		delete(m.cancelled, id)
	}
}

// setRouteHandoverLocked puts a route on the list of the handover or takes
// it off.
func (m *DynamicRoutesState) setRouteHandoverLocked(id string, on bool) {
	if m.handover[id] == on {
		return
	}
	if on {
		m.handover[id] = true
	} else {
		delete(m.handover, id)
	}
	m.tableStale = true
}

// rowsOf is the table for the routes items and the rows invalid: the routes in the
// order of their records (CaddyfileOfStoredRoutes), then the rows that do not keep the
// bounds, as they were stored.
func rowsOf(items map[string]routes.Route, order map[string]routeOrder, handover map[string]bool, invalid []store.DynamicRoute) ([]store.DynamicRoute, error) {
	rows := make([]store.DynamicRoute, 0, len(items)+len(invalid))
	for _, id := range routesInOrder(items, order) {
		raw, err := json.Marshal(items[id])
		if err != nil {
			return nil, err
		}
		rows = append(rows, store.DynamicRoute{ID: id, Route: raw, HandOver: handover[id]})
	}
	return append(rows, invalid...), nil
}

// saveRoutesLocked writes the view and the list of the handover to schild.db.
func (m *DynamicRoutesState) saveRoutesLocked() error {
	rows, err := rowsOf(m.view, m.order, m.handover, m.invalid)
	if err == nil {
		err = m.database.ReplaceDynamicRoutes(context.Background(), rows)
	}
	m.tableStale = err != nil
	return err
}

// withoutInvalid is rows without the rows of id.
func withoutInvalid(rows []store.DynamicRoute, id string) (left, dropped []store.DynamicRoute) {
	for _, x := range rows {
		if x.ID == id {
			dropped = append(dropped, x)
		} else {
			left = append(left, x)
		}
	}
	return left, dropped
}

// probeStoreLocked looks, before a call loads anything, whether its durable
// step can be taken now: on a gateway of a group cluster.db takes a write,
// on a single gateway schild.db takes the change. It is a look and no promise: the step itself can still fail,
// and then the call takes back what it loaded (changeRoute). It keeps the
// common failures (a full or read-only disk, a store that takes no write)
// from loading a route that is then refused.
func (m *DynamicRoutesState) probeStoreLocked(id string, next map[string]routes.Route) error {
	if m.routesOfGroup() {
		var err error
		if f := testRouteStore.Load(); f != nil {
			err = (*f)(m.core.DataDir, "probe", id)
		}
		if err == nil {
			err = m.groupRoutes().CanWrite()
		}
		if err != nil {
			return &routeError{refusal: dynamic_routes.ErrNotStored, cause: fmt.Errorf("cluster.db takes no write now, so route %q was not loaded and nothing was changed: %w", id, err)}
		}
		return nil
	}
	left, _ := withoutInvalid(m.invalid, id)
	rows, err := rowsOf(next, m.order, m.handover, left)
	if err == nil {
		err = m.database.CanReplaceDynamicRoutes(context.Background(), rows)
	}
	if err != nil {
		return &routeError{refusal: dynamic_routes.ErrNotStored, cause: fmt.Errorf("route %q could not be stored in schild.db, so it was not loaded and nothing was changed: %w", id, err)}
	}
	return nil
}

// removeInvalidRouteLocked is Delete for an id the view does not hold:
// it takes the row with that id that does not keep the bounds of a route out of the table
// (point 8 at the top of dynamic_routes_state.go). It was never loaded and has no
// record, so this is the only step.
func (m *DynamicRoutesState) removeInvalidRouteLocked(id string) error {
	left, dropped := withoutInvalid(m.invalid, id)
	if len(dropped) == 0 {
		return os.ErrNotExist
	}
	old, wasStale := m.invalid, m.tableStale
	m.invalid = left
	if err := m.saveRoutesLocked(); err != nil {
		m.invalid, m.tableStale = old, wasStale
		return &routeError{refusal: dynamic_routes.ErrNotStored, cause: fmt.Errorf("route %q could not be taken out of schild.db, nothing was changed: %w", id, err)}
	}
	m.core.Log.Info("routes: a stored route that did not keep the bounds of a route was removed by a call", "id", id)
	return nil
}

// cancelRouteHandoverLocked makes durable that the route old, which is on
// the list of the handover, was removed by a call and is not handed over
// (point 4 at the top of dynamic_routes_state.go).
func (m *DynamicRoutesState) cancelRouteHandoverLocked(old routes.Route) error {
	note := routeNote(old)
	var err error
	if f := testRouteStore.Load(); f != nil {
		err = (*f)(m.core.DataDir, "cancel", old.ID)
	}
	if err == nil {
		err = m.groupRoutes().CancelNew(old.ID, note)
	}
	switch {
	case err == nil:
		m.cancelled[old.ID] = note
		return nil
	case errors.Is(err, cluster.ErrHeld):
		// The record came in and is not put in yet: the look does that.
		m.stale = true
		return &routeError{refusal: dynamic_routes.ErrNotStored, cause: fmt.Errorf("the group wrote a record of route %q while the call ran, nothing was changed. The gateway takes the route of the group now: look at it and call again", old.ID)}
	}
	return &routeError{refusal: dynamic_routes.ErrNotStored, cause: fmt.Errorf("the removal of route %q could not be stored in cluster.db, nothing was changed: %w", old.ID, err)}
}

// storeRouteLocked makes the change of one route durable and puts it into
// the view, in one step under viewLock: the record first, in a group. Called
// with viewLock held, after the load.
func (m *DynamicRoutesState) storeRouteLocked(id string, r *routes.Route) error {
	old, had := m.view[id]
	if r == nil && !had {
		// A record of the group removed the route during the load.
		return os.ErrNotExist
	}
	if r != nil {
		// A record that came in during the load may have brought a route
		// with one of the hosts.
		if err := m.sharedHostLocked(*r); err != nil {
			return err
		}
	}
	oldOrder, hadOrder := m.order[id]
	onHandover, oldInvalid := m.handover[id], m.invalid
	if err := m.recordRouteChangeLocked(id, r, old, onHandover); err != nil {
		return err
	}
	if r == nil {
		delete(m.view, id)
		delete(m.order, id)
	} else {
		m.view[id] = *r
		// The route set now takes the place of a row with its id that did not
		// keep the bounds.
		m.invalid, _ = withoutInvalid(m.invalid, id)
	}
	m.viewVersion++
	err := m.saveRoutesLocked()
	if err != nil && !m.routesOfGroup() {
		// A single gateway has nothing but the table.
		m.invalid = oldInvalid
		m.setRouteHandoverLocked(id, onHandover)
	}
	if err == nil {
		return nil
	}
	if m.routesOfGroup() {
		// The record or the note of cluster.db is the state, and the view
		// holds the change: the table follows (look), and a start
		// builds the view from the records and the notes.
		m.core.Log.Warn("routes: schild.db is not written, cluster.db holds the change; trying again", "id", id, "err", err)
		return nil
	}
	m.rollbackStoredRouteLocked(id, old, had, oldOrder, hadOrder)
	return &routeError{refusal: dynamic_routes.ErrNotStored, cause: fmt.Errorf("route %q could not be stored in schild.db, nothing was changed: %w", id, err)}
}

// recordRouteChangeLocked writes the durable step of a route change: the
// record of the group (or the note that a route held before the group is not
// handed over), and keeps the list of the handover in step.
func (m *DynamicRoutesState) recordRouteChangeLocked(id string, r *routes.Route, old routes.Route, onHandover bool) error {
	if m.routesOfGroup() {
		if r == nil && onHandover {
			// The removal of a route this gateway held before it had a group
			// and never handed over gets no record: the group does not know
			// the route, and a tombstone would remove the route another
			// gateway may have set with this id. It is a note in cluster.db,
			// and the call answers only when the note is stored: the
			// table below may not be written, and a start reads it.
			if err := m.cancelRouteHandoverLocked(old); err != nil {
				return err
			}
		} else {
			rec, err := m.publishRoute(id, r)
			if err != nil {
				return &routeError{refusal: dynamic_routes.ErrNotStored, cause: fmt.Errorf("the record of route %q could not be written to the group, nothing was changed: %w", id, err)}
			}
			m.order[id] = routeOrder{hlc: rec.HLC, origin: rec.Origin}
			if _, noted := m.cancelled[id]; noted && r != nil {
				// The id is set again and has a record: the note of its
				// earlier removal is not about this route. When it cannot
				// be taken out now, the look does it; the record stands
				// against it in any case (rebuildRoutesLocked).
				if m.groupRoutes().ForgetCancelled(id) == nil {
					delete(m.cancelled, id)
				}
			}
		}
		m.setRouteHandoverLocked(id, false)
		return nil
	}
	// What a call sets without a group is this gateway's own, to hand over once it has one.
	m.setRouteHandoverLocked(id, r != nil)
	return nil
}

// rollbackStoredRouteLocked takes back a route change that a single gateway
// could not store in schild.db.
func (m *DynamicRoutesState) rollbackStoredRouteLocked(id string, old routes.Route, had bool, oldOrder routeOrder, hadOrder bool) {
	if had {
		m.view[id] = old
	} else {
		delete(m.view, id)
	}
	if hadOrder {
		m.order[id] = oldOrder
	}
	m.viewVersion++
	m.tableStale = false // the table holds the view of before
}

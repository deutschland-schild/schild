package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
)

func (a *App) routesPath() string {
	return filepath.Join(a.dataDir, routesFileName)
}

func (a *App) routesHandoverPath() string {
	return filepath.Join(a.dataDir, routesHandoverFileName)
}

// routesHandoverFile is routes-handover.json.
type routesHandoverFile struct {
	V        int      `json:"v"`
	Handover []string `json:"handover"`
}

// ensureRoutesLocked reads routes.json, the list of the handover and the
// notes of the routes that were removed before their handover, once. A file
// that is there and cannot be read is an error, and the next call reads
// again: the view is never taken for empty then.
func (a *App) ensureRoutesLocked() error {
	if a.routes.loaded {
		return nil
	}
	items := map[string]routes.Route{}
	var invalid []invalidRoute
	raw, err := os.ReadFile(a.routesPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return &RouteError{Code: RouteUnreadable, Err: fmt.Errorf("the routes of this gateway cannot be read: %w", err)}
	default:
		unreadable := func(err error) error {
			return &RouteError{Code: RouteUnreadable, Err: fmt.Errorf("the routes of this gateway cannot be read: %s: %w. Repair the file, or move it away: a gateway of a group takes its routes from the group again", a.routesPath(), err)}
		}
		var rows []json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return unreadable(err)
		}
		for i, row := range rows {
			var r routes.Route
			if err := json.Unmarshal(row, &r); err != nil {
				return unreadable(fmt.Errorf("route %d of the list: %w", i+1, err))
			}
			if err := r.Validate(); err != nil {
				// Not left out: the next write of the file would drop it for
				// good, and an older build may have taken it.
				invalid = append(invalid, invalidRoute{id: r.ID, raw: row})
				a.log.Warn("routes: a route of routes.json does not keep the bounds of a route. It is not loaded and not handed over, and it stays in the file as it is. Set the route again within the bounds (PUT /routes/{id}), or remove it (DELETE /routes/{id}). A route without a usable id is taken out of the file by hand while the gateway is stopped",
					"file", a.routesPath(), "id", r.ID, "err", err)
				continue
			}
			items[r.ID] = r
		}
	}
	cancelled := map[string]string{}
	if a.Cluster != nil {
		notes, err := a.Cluster.CancelledNew(contract.ClassRoutes)
		if err != nil {
			// Without the notes a route that was removed could be handed over.
			return &RouteError{Code: RouteUnreadable, Err: fmt.Errorf("the routes of this gateway cannot be read: the notes of the removed routes in cluster.db: %w", err)}
		}
		for id, note := range notes {
			cancelled[id] = string(note)
		}
	}
	a.routes.items, a.routes.order, a.routes.invalid, a.routes.cancelled, a.routes.loaded = items, map[string]routeOrder{}, invalid, cancelled, true
	a.routes.gen++
	a.readRouteHandoverLocked()
	return nil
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
// handover every route whose removal is noted in cluster.db and that the
// files still hold: the call that removed it stored the note and could not
// write the files, or the gateway stopped between the two. Called after
// the list of the handover was read.
func (a *App) applyRouteCancelsLocked() {
	for id, note := range a.routes.cancelled {
		r, ok := a.routes.items[id]
		if !ok || !a.routes.handover[id] || routeNote(r) != note {
			continue
		}
		delete(a.routes.items, id)
		delete(a.routes.order, id)
		a.setRouteHandoverLocked(id, false)
		a.routes.gen++
		a.routes.fileStale = true
		a.log.Info("routes: a route that a call removed before this gateway handed it over is taken out of routes.json now; cluster.db held the removal, the file did not", "id", id)
	}
}

// forgetRouteCancelsLocked removes the notes of cluster.db once both files
// are written without the routes they name: from then on the files say
// what the notes said.
func (a *App) forgetRouteCancelsLocked(node *cluster.Node) {
	if len(a.routes.cancelled) == 0 || a.routes.fileStale || a.routes.handoverStale || a.routes.handoverErr != nil {
		return
	}
	for id := range a.routes.cancelled {
		if err := node.ForgetCancelled(contract.ClassRoutes, id); err != nil {
			ratelog.Warn(a.log, "routes: the note of a removed route is not taken out of cluster.db, trying again", "id", id, "err", err)
			return
		}
		delete(a.routes.cancelled, id)
	}
}

// readRouteHandoverLocked reads the list of the handover. A gateway of a
// group without the file starts in a group for the first time with this
// build: every route it holds is one it may have to hand over, and the
// first look at the records takes off the list what the group knows.
func (a *App) readRouteHandoverLocked() {
	a.routes.handover, a.routes.handoverErr = map[string]bool{}, nil
	raw, err := os.ReadFile(a.routesHandoverPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
		if a.Cluster != nil {
			for id := range a.routes.items {
				a.routes.handover[id] = true
			}
			a.routes.handoverStale = true
		}
		a.applyRouteCancelsLocked()
		return
	case err == nil:
		var f routesHandoverFile
		if err = json.Unmarshal(raw, &f); err == nil {
			for _, id := range f.Handover {
				if _, ok := a.routes.items[id]; ok {
					a.routes.handover[id] = true
				} else {
					// The file names a route that routes.json does not hold
					// (a stop between the two writes): it is written again.
					a.routes.handoverStale = true
				}
			}
			a.applyRouteCancelsLocked()
			return
		}
	}
	a.routes.handoverErr = err
}

// saveRouteHandoverLocked writes the list of the handover.
func (a *App) saveRouteHandoverLocked() {
	if a.routes.handoverErr != nil {
		return // never over a file that was not read
	}
	f := routesHandoverFile{V: 1, Handover: make([]string, 0, len(a.routes.handover))}
	for id := range a.routes.handover {
		f.Handover = append(f.Handover, id)
	}
	sort.Strings(f.Handover)
	raw, err := json.Marshal(f)
	if err == nil {
		err = writeFileInPlace(a.routesHandoverPath(), append(raw, '\n'))
	}
	a.routes.handoverStale = err != nil
	if err != nil {
		ratelog.Warn(a.log, "routes: the list of the routes to hand over is not written, trying again", "err", err)
	}
}

// setRouteHandoverLocked puts a route on the list of the handover or takes
// it off. On a single gateway the list is kept only when there is one: a
// gateway that never had a group needs none, all its routes are its own.
func (a *App) setRouteHandoverLocked(id string, on bool) {
	if a.routes.handover[id] == on {
		return
	}
	if on {
		a.routes.handover[id] = true
	} else {
		delete(a.routes.handover, id)
	}
	a.routes.handoverStale = true
}

// syncDir makes a rename or a removal in dir last over a power loss. An
// error means a start may read what was there before.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// writeFileInPlace writes raw to path in one step: a file next to it,
// synced, then renamed.
func writeFileInPlace(path string, raw []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The new name lasts over a power loss: the note of a removed route is
	// taken out of cluster.db once the files are written without it.
	return syncDir(filepath.Dir(path))
}

// probeFile reports whether a file of raw can be written next to path now:
// what writeFileInPlace does before it renames. It leaves nothing.
func probeFile(path string, raw []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	_ = os.Remove(tmp)
	return err
}

// routesFileOf is routes.json for the routes items and the rows invalid:
// the routes in the order of their records (additionalCaddyfile), then the
// rows that do not keep the bounds, as they stood in the file.
func routesFileOf(items map[string]routes.Route, order map[string]routeOrder, invalid []invalidRoute) ([]byte, error) {
	rows := make([]json.RawMessage, 0, len(items)+len(invalid))
	for _, id := range routesInOrder(items, order) {
		row, err := json.Marshal(items[id])
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	for _, x := range invalid {
		rows = append(rows, x.raw)
	}
	raw, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// saveRoutesLocked writes routes.json.
func (a *App) saveRoutesLocked() error {
	raw, err := routesFileOf(a.routes.items, a.routes.order, a.routes.invalid)
	if err == nil {
		err = writeFileInPlace(a.routesPath(), raw)
	}
	a.routes.fileStale = err != nil
	return err
}

// withoutInvalid is rows without the rows of id.
func withoutInvalid(rows []invalidRoute, id string) (left, dropped []invalidRoute) {
	for _, x := range rows {
		if x.id == id {
			dropped = append(dropped, x)
		} else {
			left = append(left, x)
		}
	}
	return left, dropped
}

// probeStoreLocked looks, before a call loads anything, whether its durable
// step can be taken now: on a gateway of a group cluster.db takes a write,
// on a single gateway routes.json with the change can be written next to
// its place. It is a look and no promise: the step itself can still fail,
// and then the call takes back what it loaded (changeRoute). It keeps the
// common failures (a full or read-only disk, a store that takes no write)
// from loading a route that is then refused.
func (a *App) probeStoreLocked(id string, next map[string]routes.Route) error {
	if a.routesOfGroup() {
		var err error
		if f := testRouteStore.Load(); f != nil {
			err = (*f)(a, "probe", id)
		}
		if err == nil {
			err = a.Cluster.CanWrite()
		}
		if err != nil {
			return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("cluster.db takes no write now, so route %q was not loaded and nothing was changed: %w", id, err)}
		}
		return nil
	}
	left, _ := withoutInvalid(a.routes.invalid, id)
	raw, err := routesFileOf(next, a.routes.order, left)
	if err == nil {
		err = probeFile(a.routesPath(), raw)
	}
	if err != nil {
		return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("route %q could not be stored in %s, so it was not loaded and nothing was changed: %w", id, a.routesPath(), err)}
	}
	return nil
}

// removeInvalidRouteLocked is DeleteRoute for an id the view does not hold:
// it takes the rows of routes.json with that id that do not keep the bounds
// of a route out of the file (point 8 at the top of routes.go). They were
// never loaded and have no record, so the file is the only step.
func (a *App) removeInvalidRouteLocked(id string) error {
	left, dropped := withoutInvalid(a.routes.invalid, id)
	if len(dropped) == 0 {
		return os.ErrNotExist
	}
	old, wasStale := a.routes.invalid, a.routes.fileStale
	a.routes.invalid = left
	if err := a.saveRoutesLocked(); err != nil {
		a.routes.invalid, a.routes.fileStale = old, wasStale
		return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("route %q could not be taken out of %s, nothing was changed: %w", id, a.routesPath(), err)}
	}
	a.log.Info("routes: a route of routes.json that did not keep the bounds of a route was removed by a call", "id", id)
	return nil
}

// cancelRouteHandoverLocked makes durable that the route old, which is on
// the list of the handover, was removed by a call and is not handed over
// (point 4 at the top of routes.go).
func (a *App) cancelRouteHandoverLocked(old routes.Route) error {
	note := routeNote(old)
	var err error
	if f := testRouteStore.Load(); f != nil {
		err = (*f)(a, "cancel", old.ID)
	}
	if err == nil {
		err = a.Cluster.CancelNew(contract.ClassRoutes, old.ID, []byte(note))
	}
	switch {
	case err == nil:
		a.routes.cancelled[old.ID] = note
		return nil
	case errors.Is(err, cluster.ErrHeld):
		// The record came in and is not put in yet: the look does that.
		a.routes.stale = true
		return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("the group wrote a record of route %q while the call ran, nothing was changed. The gateway takes the route of the group now: look at it and call again", old.ID)}
	}
	return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("the removal of route %q could not be stored in cluster.db, nothing was changed: %w", old.ID, err)}
}

// storeRouteLocked makes the change of one route durable and puts it into
// the view, in one step under mu: the record first, in a group. Called
// with mu held, after the load.
func (a *App) storeRouteLocked(id string, r *routes.Route) error {
	old, had := a.routes.items[id]
	if r == nil && !had {
		// A record of the group removed the route during the load.
		return os.ErrNotExist
	}
	if r != nil {
		// A record that came in during the load may have brought a route
		// with one of the hosts.
		if err := a.sharedHostLocked(*r); err != nil {
			return err
		}
	}
	oldOrder, hadOrder := a.routes.order[id]
	onHandover, oldInvalid := a.routes.handover[id], a.routes.invalid
	if err := a.recordRouteChangeLocked(id, r, old, onHandover); err != nil {
		return err
	}
	if r == nil {
		delete(a.routes.items, id)
		delete(a.routes.order, id)
	} else {
		a.routes.items[id] = *r
		// The route set now takes the place of a row of the file with its
		// id that did not keep the bounds.
		a.routes.invalid, _ = withoutInvalid(a.routes.invalid, id)
	}
	a.routes.gen++
	err := a.saveRoutesLocked()
	if err != nil && !a.routesOfGroup() {
		// A single gateway has nothing but the file.
		a.routes.invalid = oldInvalid
		a.setRouteHandoverLocked(id, onHandover)
	}
	if a.routes.handoverStale {
		a.saveRouteHandoverLocked()
	}
	if err == nil {
		return nil
	}
	if a.routesOfGroup() {
		// The record or the note of cluster.db is the state, and the view
		// holds the change: the file follows (syncRoutes), and a start
		// builds the view from the records and the notes.
		a.log.Warn("routes: routes.json is not written, cluster.db holds the change; trying again", "id", id, "err", err)
		return nil
	}
	a.rollbackStoredRouteLocked(id, old, had, oldOrder, hadOrder)
	return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("route %q could not be stored in %s, nothing was changed: %w", id, a.routesPath(), err)}
}

// recordRouteChangeLocked writes the durable step of a route change: the
// record of the group (or the note that a route held before the group is not
// handed over), and keeps the list of the handover in step.
func (a *App) recordRouteChangeLocked(id string, r *routes.Route, old routes.Route, onHandover bool) error {
	if a.routesOfGroup() {
		if r == nil && onHandover {
			// The removal of a route this gateway held before it had a group
			// and never handed over gets no record: the group does not know
			// the route, and a tombstone would remove the route another
			// gateway may have set with this id. It is a note in cluster.db,
			// and the call answers only when the note is stored: the two
			// files below may not be written, and a start reads them.
			if err := a.cancelRouteHandoverLocked(old); err != nil {
				return err
			}
		} else {
			rec, err := a.publishRoute(id, r)
			if err != nil {
				return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("the record of route %q could not be written to the group, nothing was changed: %w", id, err)}
			}
			a.routes.order[id] = routeOrder{hlc: rec.HLC, origin: rec.Origin}
			if _, noted := a.routes.cancelled[id]; noted && r != nil {
				// The id is set again and has a record: the note of its
				// earlier removal is not about this route. When it cannot
				// be taken out now, the look does it; the record stands
				// against it in any case (rebuildRoutesLocked).
				if a.Cluster.ForgetCancelled(contract.ClassRoutes, id) == nil {
					delete(a.routes.cancelled, id)
				}
			}
		}
		a.setRouteHandoverLocked(id, false)
		return nil
	}
	if a.routes.handoverStale || len(a.routes.handover) > 0 || fileExists(a.routesHandoverPath()) {
		// A gateway that had a group and runs without one: what a call sets
		// now is its own, to hand over when it has a group again.
		a.setRouteHandoverLocked(id, r != nil)
	}
	return nil
}

// rollbackStoredRouteLocked takes back a route change that a single gateway
// could not store in routes.json.
func (a *App) rollbackStoredRouteLocked(id string, old routes.Route, had bool, oldOrder routeOrder, hadOrder bool) {
	if had {
		a.routes.items[id] = old
	} else {
		delete(a.routes.items, id)
	}
	if hadOrder {
		a.routes.order[id] = oldOrder
	}
	a.routes.gen++
	a.routes.fileStale = false // the file holds the view of before
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

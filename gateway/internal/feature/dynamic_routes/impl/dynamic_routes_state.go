package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// The routes of this gateway: what holds, and what settles a doubt.
//
//  1. In a group the records are the state. What this gateway holds (view,
//     routes.json) is its view of the records that are the state of the
//     class. The view is built from them again and again: at the start,
//     with every record taken (TakeGroupRoute), and by a look every second that
//     compares when the store changed, when a step failed, and every 30 s
//     anyway (look, rebuildRoutesLocked). This gateway's own records
//     count like any other. A view that differs for whatever reason (a stop
//     between the commit of a record and its handler, a routes.json that
//     was not written) is put right from the records.
//
//  2. A call is answered only when it is durable. In a group the durable
//     step is the commit of the record, and the clock of that record is the
//     order of the change: it is taken once, in the transaction that stores
//     the record. A call has no later write. When the record is not
//     written, the call is refused, the routes of before are loaded again
//     and nothing is kept to try later. So no change of this gateway comes
//     after a later removal on another one, nothing is inferred from a
//     file, and there is no list of pending writes that could grow. On a
//     single gateway the durable step is routes.json.
//
//  3. A call runs in this order: the bounds of the route (contract/routes),
//     its hosts against the routes held, a look whether the durable step
//     can be taken now (probeStoreLocked), the load into Caddy, and then
//     under viewLock the record and the view in one step, routes.json last. A
//     call refused before the load changed nothing. A call refused after it
//     (the record or the file is not written although the look passed) ran
//     its routes for the time of that write: what it loaded is taken back.
//     When that fails too, the answer says so and the look loads the view
//     until it runs. A routes.json that is not written after the record is
//     no failure of the call: the record is the state, the file follows.
//
//  4. Routes a gateway held before it had a group are a list of their own
//     (handover, routes-handover.json in the data directory): the routes of
//     routes.json at the first start in a group, and what a call sets while
//     the gateway runs without a group. They are no changes made by a
//     call. Once the gateway is in step, each is written only when the
//     group holds no record of its id, a tombstone included, in one step
//     with that look (cluster.GroupRoutes.PublishNew). A record of the group for
//     the id, a tombstone included, ends the handover of that route: the
//     group's stands, and what this gateway held is kept in cluster.db
//     (table replaced). A route that is neither on that list nor named by a
//     record is not the group's: once the gateway is in step it gives the
//     route up, with a copy in the same table. So a former member that
//     comes back with a new cluster directory and its list brings nothing
//     back.
//
//     A route removed by a call while it is still on that list has no
//     record, and gets none: a tombstone would remove the route another
//     gateway may have set with the same id. Its removal is a note in
//     cluster.db (cluster.GroupRoutes.CancelNew), written only when the store
//     holds no record of the id, in one step with that look. The call
//     answers once the note is stored. While the note is there the store
//     writes no handover of the id, and a start takes the route off the
//     view and the list whatever the two files say. The note goes once
//     both files are written without the route.
//
//  5. A gateway that was away longer than a removal is remembered drops its
//     records of the class at its start (cluster.GroupRoutes.Stale). When a member
//     that is in step brought it in step, it takes the routes of the group
//     whole and hands nothing over. When every gateway was away as long,
//     they come in step as a new group, and each hands over what it holds.
//
//  6. A host belongs to one route. A call is refused when its route shares
//     a host with another route held. Two gateways can still each take
//     such a route at the same moment. Every gateway then decides the same
//     way: the routes are looked at in the order of their records (the
//     earlier clock first, then the smaller origin, then the id; routes
//     without a record last, by id), and a route is loaded unless a route
//     before it that is loaded has one of its hosts. The route that lost
//     stays in the view and in routes.json, is named in the log and by
//     RouteConflicts, and is loaded once the other route is removed or one
//     of the two has other hosts. Routes that share no host are not held up.
//
//  7. Loads. loadLock is held from the reading of the view to the end of its
//     load, so no load puts an older view in force after a newer one. A
//     record taken schedules a load 150 ms later, at the latest 1 s after
//     the first record that waits. The look loads again, with a wait that
//     doubles up to a minute, while the routes that run are not the view:
//     after a load that failed, and after a start or a reload that read
//     other routes. A start and a reload read routes.json and put the
//     routes behind the Caddyfile themselves
//     (CaddyfileOfStoredRoutes), so
//     there is no moment without them. A load of the routes puts them
//     behind the Caddyfile that runs, as the gateway holds it in memory:
//     a change of the file comes in with `schild reload` and not with the
//     next route. When a reload came in between, the load is refused and
//     the look tries again.
//
//  8. A routes.json or a routes-handover.json that is there and cannot be
//     read is an error and never an empty list. While routes.json is
//     unreadable every call is refused, the reads included, and nothing is
//     loaded or written; while the list of the handover is unreadable
//     nothing is handed over and nothing given up. A route of routes.json
//     that does not keep the bounds of this build (an older build took a
//     longer upstream) is not loaded and not handed over, and it stays in
//     the file as it is until a call sets or removes its id.
//
// Lock order: loadLock, then viewLock. The handler of the class (TakeGroupRoute) runs
// in the goroutine of the sync, which holds the node's lock of one take at a
// time (takeMu) and no other lock of the node. With viewLock held this file calls
// the node only where the node takes its write or roster lock and gives it
// back (Get, State, Publish, PublishRemoval, PublishNew, CancelNew,
// CancelledNew, ForgetCancelled, CanWrite, Keep, Synced, Stale); it never
// calls what waits for a take (Resync, Take). Reading the Caddyfile and the
// load itself take the lock of the ingress and run without viewLock: a load holds
// that lock for as long as Caddy takes. A load ends the config whose module
// makes it: DynamicRoutesService.Stop waits for no load, and
// NewDynamicRoutesState takes neither lock.

// DynamicRoutesState holds the routes of this gateway. The top of this file says what it
// guarantees, and in which order its locks are taken.
//
// It outlives a reload as a whole. A call that sets a route reloads Caddy and
// stores the route after that: by then another instance of the module runs, and
// what it does to the routes has to wait for the same locks and see the change.
type DynamicRoutesState struct {
	// dependencies
	core modules.SchildCore // what is taken from it is the gateway's, not that of a config

	// state
	loadLock sync.Mutex // held for a whole load
	viewLock sync.Mutex // for all fields below but changing

	// view is what this gateway holds, by id; loaded: it was read from routes.json.
	view   map[string]routes.Route
	loaded bool
	// invalid is the rows of routes.json that do not keep the bounds of a
	// route, as they stand in the file (point 8).
	invalid []invalidRoute
	// order is the place of the record of each route of view.
	order map[string]routeOrder
	// viewVersion moves with every change of view or order.
	viewVersion uint64
	// fileStale: routes.json is not what view says; the look writes it.
	fileStale bool

	// handover is the list of point 4. handoverErr: its file is there and
	// cannot be read. handoverStale: the file is not what the list says.
	handover      map[string]bool
	handoverErr   error
	handoverStale bool
	// inStepSeen: since its start this gateway looked, in step with its
	// group, at the routes it holds without a record.
	inStepSeen    bool
	handoverFails int
	handoverNext  time.Time
	// handoverAfter is the id of the last route whose handover failed: the
	// next look goes on behind it, so one route that cannot be written
	// does not hold up the others.
	handoverAfter string
	// cancelled is the notes of cluster.db of the routes that were removed
	// while they were on the list of the handover (point 4), by id: what
	// identifies the route that was removed (routeNote).
	cancelled map[string]string

	// What the look last compared with the records.
	compared   bool
	comparedAt time.Time
	seenGen    uint64
	// stale: a step failed, compare at the next look whatever the store says.
	stale bool

	// What runs. loadedOK and loadedVersion: the routes of view at viewVersion are
	// loaded. loadKnown: this config looked at the Caddyfile in force
	// (DynamicRoutesService.lookEverySecond, startLoad).
	loadKnown     bool
	loadedOK      bool
	loadedVersion uint64
	loadFails     int
	loadNext      time.Time
	// stopTimer stops the load a record scheduled.
	stopTimer func() bool
	// waitingSince is when the first record came whose load still waits.
	waitingSince time.Time
	// notLoaded is what the last load left out (point 6), by route id.
	notLoaded map[string]RouteConflict
	// noIngressSaid: the log said that this gateway loads no routes.
	noIngressSaid bool

	// changing: a call loads routes, and routes.json holds them a moment
	// later (CaddyfileChanging).
	changing atomic.Bool
}

// invalidRoute is a row of routes.json that does not keep the bounds of a
// route: its id as far as it could be read, and the row as it stands.
type invalidRoute struct {
	id  string
	raw json.RawMessage
}

// routeOrder is where the record of a route stands among the records of
// the class; the zero value: the route has no record.
type routeOrder struct {
	hlc    uint64
	origin string
}

// routeError is a refusal of PutRoute or DeleteRoute that is not a refusal
// of the load and not "no such route" (os.ErrNotExist).
type routeError struct {
	Code string
	Err  error
}

// RouteConflict names a route that is held and not loaded, because a route
// whose record is earlier has one of its hosts.
type RouteConflict struct {
	ID     string `json:"id"`
	Host   string `json:"host"`
	HeldBy string `json:"held_by"`
}

// The codes of a routeError: a closed list.
const (
	// routeInvalid: the route does not keep the bounds of contract/routes.
	routeInvalid = "invalid"
	// RouteHostTaken: another route this gateway holds has one of the hosts.
	RouteHostTaken = "host_taken"
	// RouteNotStored: the change could not be made durable (the record of
	// the group, or routes.json on a single gateway). Nothing changed,
	// unless the text says that the routes of before are not loaded yet.
	RouteNotStored = "not_stored"
	// RouteUnreadable: routes.json is there and cannot be read.
	RouteUnreadable = "unreadable"
)

const (
	routesFileName = "routes.json"
	// routesHandoverFileName is the list of the routes this gateway held
	// before it had a group and has not handed over (point 4 above). It is
	// in the data directory and not in cluster.db: a new cluster directory
	// must not turn the routes of a former member into routes to hand over.
	routesHandoverFileName = "routes-handover.json"
	routeReloadDebounce    = 150 * time.Millisecond
	// routeReloadLatest bounds the debounce: records that keep arriving do
	// not put a load off for longer.
	routeReloadLatest = time.Second
	// routesLookEvery is how often a gateway looks whether its view, its
	// files and the routes that run are what they have to be (look).
	routesLookEvery = time.Second
	// routesCompareEvery is how often the view is compared with the records
	// when nothing says that they changed.
	routesCompareEvery = 30 * time.Second
	// routesHandoverPerLook bounds the records of one look, so the lock of
	// the routes is not held for long. routesHandoverFailsPerLook bounds
	// the writes of one look that fail.
	routesHandoverPerLook      = 32
	routesHandoverFailsPerLook = 4
	// routeRetryMax bounds the wait between two tries of a load or of a
	// handover that failed.
	routeRetryMax = time.Minute
)

// errNoIngress: this gateway runs no Caddyfile, so it loads no routes.
var errNoIngress = errors.New("ingress.caddyfile is not configured")

// NewDynamicRoutesState reads nothing: a routes.json that cannot be read refuses the calls
// and no config, and the notes of the group are there only once the group runs.
func NewDynamicRoutesState(core modules.SchildCore) *DynamicRoutesState {
	return &DynamicRoutesState{core: core}
}

func (e *routeError) Error() string { return e.Err.Error() }
func (e *routeError) Unwrap() error { return e.Err }

// RouteCode is the code of err, "" when it has none.
func RouteCode(err error) string {
	var e *routeError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// ListRoutes returns all declarative routes this gateway holds sorted by
// ID. An error means that the routes are not known (routes.json or the
// notes of cluster.db cannot be read): never an empty list then.
func (m *DynamicRoutesState) ListRoutes() ([]routes.Route, error) {
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	if err := m.ensureRoutesLocked(); err != nil {
		ratelog.Error(m.core.Log, "routes: "+err.Error())
		return nil, err
	}
	out := make([]routes.Route, 0, len(m.view))
	for _, r := range m.view {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// GetRoute returns one declarative route by ID. An error means that the
// routes are not known, as for ListRoutes: never "no such route" then.
func (m *DynamicRoutesState) GetRoute(id string) (routes.Route, bool, error) {
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	if err := m.ensureRoutesLocked(); err != nil {
		ratelog.Error(m.core.Log, "routes: "+err.Error())
		return routes.Route{}, false, err
	}
	r, ok := m.view[id]
	return r, ok, nil
}

// RouteConflicts names the routes this gateway holds and does not load,
// sorted by id: at its last load a route whose record is earlier had one of
// their hosts.
func (m *DynamicRoutesState) RouteConflicts() []RouteConflict {
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	out := make([]RouteConflict, 0, len(m.notLoaded))
	for _, c := range m.notLoaded {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// group is the routes of the group, nil on a gateway that has none.
func (m *DynamicRoutesState) group() cluster.GroupRoutes {
	if group := cluster.Of(m.core); group != nil {
		return group.Routes()
	}
	return nil
}

// routesOfGroup reports whether this gateway has a group: its routes are
// then the routes of the group, and a change is a record.
func (m *DynamicRoutesState) routesOfGroup() bool {
	return m.group() != nil
}

// CaddyfileChanging reports a load on its way. A reload in between would take the
// new route away again, and is refused.
func (m *DynamicRoutesState) CaddyfileChanging() bool { return m.changing.Load() }

// Destruct ends the load that a record scheduled: no config uses the routes any
// more.
func (m *DynamicRoutesState) Destruct() error {
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	if m.stopTimer != nil {
		m.stopTimer()
	}
	return nil
}

// PutRoute checks a route, loads it into Caddy without downtime and makes
// it durable: the record of the group, or routes.json on a single gateway.
// A call that returns an error changed nothing (point 3 at the top of this
// file).
func (m *DynamicRoutesState) PutRoute(ctx context.Context, route routes.Route) error {
	if err := route.Validate(); err != nil {
		return &routeError{Code: routeInvalid, Err: err}
	}
	return m.changeRoute(route.ID, &route)
}

// DeleteRoute removes a declarative route: it loads the other routes, and
// makes the removal durable as PutRoute does (in a group a tombstone).
func (m *DynamicRoutesState) DeleteRoute(ctx context.Context, id string) error {
	return m.changeRoute(id, nil)
}

// changeRoute is PutRoute (r set) and DeleteRoute (r nil).
func (m *DynamicRoutesState) changeRoute(id string, route *routes.Route) error {
	m.loadLock.Lock()
	defer m.loadLock.Unlock()
	m.viewLock.Lock()
	if err := m.ensureRoutesLocked(); err != nil {
		m.viewLock.Unlock()
		return err
	}
	if route == nil {
		if _, ok := m.view[id]; !ok {
			err := m.removeInvalidRouteLocked(id)
			m.viewLock.Unlock()
			return err
		}
	} else if err := m.sharedHostLocked(*route); err != nil {
		m.viewLock.Unlock()
		return err
	}
	// The view with the change, as it would be loaded.
	next := make(map[string]routes.Route, len(m.view)+1)
	for otherID, other := range m.view {
		next[otherID] = other
	}
	if route == nil {
		delete(next, id)
	} else {
		next[id] = *route
	}
	candidate, notLoaded := resolveRoutes(next, m.order)
	versionBefore := m.viewVersion
	err := m.probeStoreLocked(id, next)
	m.viewLock.Unlock()
	if err != nil {
		// Nothing was loaded: the call changed nothing at any moment.
		return err
	}

	m.changing.Store(true)
	defer m.changing.Store(false)
	if err := m.loadRoutes(candidate); err != nil {
		return err
	}

	m.viewLock.Lock()
	err = m.storeRouteLocked(id, route)
	if err == nil {
		// What runs is the view, unless a record came in during the load:
		// that one scheduled a load of its own.
		if m.viewVersion == versionBefore+1 {
			m.loadedOK, m.loadedVersion = true, m.viewVersion
			m.loadFails, m.loadNext = 0, time.Time{}
			m.noteNotLoadedRoutesLocked(notLoaded)
		}
		m.viewLock.Unlock()
		return nil
	}
	m.viewLock.Unlock()
	// Not durable: the routes of before run again, or the answer says that
	// they do not yet.
	if loadErr := m.loadViewLocked(); loadErr != nil {
		m.core.Log.Error("routes: a change that could not be stored was loaded, and the routes of before could not be loaded again; trying until they run", "id", id, "err", loadErr)
		err = &routeError{Code: RouteNotStored, Err: fmt.Errorf("%w. The change was loaded into Caddy, and the routes of before could not be loaded again (%v); the gateway tries until they run", err, loadErr)}
	}
	return err
}

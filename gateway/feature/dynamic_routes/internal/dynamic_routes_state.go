package internal

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// The routes of this gateway: what holds, and what settles a doubt.
//
//  1. In a group the records are the state. What this gateway holds (view,
//     and table dynamic_routes of schild.db) is its view of the records that are the state of the
//     class. The view is built from them again and again: at the start,
//     with every record taken (TakeGroupRoute), and by a look every second that
//     compares when the store changed, when a step failed, and every 30 s
//     anyway (look, rebuildRoutesLocked). This gateway's own records
//     count like any other. A view that differs for whatever reason (a stop
//     between the commit of a record and its handler, a table that
//     was not written) is put right from the records.
//
//  2. A call is answered only when it is durable. In a group the durable
//     step is the commit of the record, and the clock of that record is the
//     order of the change: it is taken once, in the transaction that stores
//     the record. A call has no later write. When the record is not
//     written, the call is refused, the routes of before are loaded again
//     and nothing is kept to try later. So no change of this gateway comes
//     after a later removal on another one, nothing is inferred from the
//     table, and there is no list of pending writes that could grow. On a
//     single gateway the durable step is the table.
//
//  3. A call runs in this order: the bounds of the route (contract/routes),
//     its hosts against the routes held, a look whether the durable step
//     can be taken now (probeStoreLocked), the load into Caddy, and then
//     under viewLock the record and the view in one step, the table last. A
//     call refused before the load changed nothing. A call refused after it
//     (the record or the table is not written although the look passed) ran
//     its routes for the time of that write: what it loaded is taken back.
//     When that fails too, the answer says so and the look loads the view
//     until it runs. A table that is not written after the record is
//     no failure of the call: the record is the state, the table follows.
//
//  4. Routes a gateway held before it had a group are a list of their own
//     (handover, column hand_over of the table): what a call sets while
//     the gateway runs without a group. The list lies in schild.db and not in
//     cluster.db: a new cluster directory must not turn the routes of a former
//     member into routes to hand over. They are no changes made by a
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
//     view and the list whatever the table says. The note goes once
//     the table is written without the route.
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
//     stays in the view and in the table, is named in the log and by
//     RouteConflicts, and is loaded once the other route is removed or one
//     of the two has other hosts. Routes that share no host are not held up.
//
//  7. Loads. loadLock is held from the reading of the view to the end of its
//     load, so no load puts an older view in force after a newer one. A
//     record taken schedules a load 150 ms later, at the latest 1 s after
//     the first record that waits. The look loads again, with a wait that
//     doubles up to a minute, while the routes that run are not the view:
//     after a load that failed, and after a start or a reload that read
//     other routes. A start and a reload read the table and put the
//     routes behind the Caddyfile themselves
//     (CaddyfileOfStoredRoutes), so
//     there is no moment without them. A load of the routes puts them
//     behind the Caddyfile that runs, as the gateway holds it in memory:
//     a change of the file comes in with `schild reload` and not with the
//     next route. When a reload came in between, the load is refused and
//     the look tries again.
//
//  8. A table that is there and cannot be read is an error and never an
//     empty list. Meanwhile every call is refused, the reads included, and
//     nothing is loaded, written or handed over. A stored route that does not
//     keep the bounds of this build (another build may take more) is not
//     loaded and not handed over, and it stays stored as it is until a call
//     sets or removes its id.
//
//  9. A route is a website behind schild. Only the operator leaves one without it, with
//     `schild off` in the Caddyfile: whoever may set a route must not open a website that
//     way. A call with schild: false is refused. Such a route that is stored or comes from
//     the group stays in the view and in the table, is named in the log and is not loaded.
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
	core     modules.SchildCore // what is taken from it is the gateway's, not that of a config
	database *store.Store       // of Connect
	// cluster is of Connect, nil without a group.
	cluster cluster.Group

	// state
	loadLock sync.Mutex // held for a whole load
	viewLock sync.Mutex // for all fields below but the last three

	// view is what this gateway holds, by id; loaded: it was read from the table.
	view   map[string]routes.Route
	loaded bool
	// invalid is the rows of the table that do not keep the bounds of a
	// route, as they are stored (point 8).
	invalid []store.DynamicRoute
	// order is the place of the record of each route of view.
	order map[string]routeOrder
	// viewVersion moves with every change of view or order.
	viewVersion uint64
	// tableStale: schild.db is not what view and handover say; the look writes it.
	tableStale bool

	// handover is the list of point 4.
	handover map[string]bool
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

	// changing: a call loads routes, and schild.db holds them a moment
	// later (LoadingSiteBlocks).
	changing atomic.Bool
	// runningConfigs is how many configs started and did not stop yet: two during a reload.
	runningConfigs atomic.Int32
	// loads are the loads the look began. They go on when the config of that look ends.
	loads background_loops.BackgroundLoops
}

// routeOrder is where the record of a route stands among the records of
// the class; the zero value: the route has no record.
type routeOrder struct {
	hlc    uint64
	origin string
}

// Any other error of Put or Delete says that the route breaks a rule of contract/routes, or
// that Caddy or a check of schild refused to load the routes.
var (
	ErrHostTaken = errors.New("another route has the host")
	// ErrNotStored: the record of the group, or schild.db on a single gateway, could not
	// be written. The same call may pass later.
	ErrNotStored = errors.New("the change could not be stored")
	// ErrUnreadable: what this gateway stored is there and cannot be read.
	ErrUnreadable = errors.New("the stored routes cannot be read")
)

// routeError is one of these errors. Its text is that of cause, which says
// what happened to which route.
type routeError struct{ refusal, cause error }

// RouteConflict names a route that is held and not loaded, because a route
// whose record is earlier has one of its hosts.
type RouteConflict struct {
	ID     string `json:"id"`
	Host   string `json:"host"`
	HeldBy string `json:"held_by"`
}

const (
	routeReloadDebounce = 150 * time.Millisecond
	// routeReloadLatest bounds the debounce: records that keep arriving do
	// not put a load off for longer.
	routeReloadLatest = time.Second
	// routesLookEvery is how often a gateway looks whether its view,
	// schild.db and the routes that run are what they have to be (look).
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

// errNoIngress: the operator wrote the sites for a Caddy of his own, so schild loads no routes.
var errNoIngress = errors.New("this gateway runs without a Caddyfile that schild loads")

// NewDynamicRoutesState reads nothing: a table that cannot be read refuses the calls
// and no config, and the notes of the group are there only once the group runs.
func NewDynamicRoutesState(core modules.SchildCore) *DynamicRoutesState {
	return &DynamicRoutesState{core: core}
}

func (e *routeError) Error() string   { return e.cause.Error() }
func (e *routeError) Unwrap() []error { return []error{e.refusal, e.cause} }

// List returns the routes sorted by id. An error means that they are not known, so there is
// never an empty list instead.
func (m *DynamicRoutesState) List() ([]routes.Route, error) {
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

// Get has found false for a route this gateway does not have. An error means that it is not
// known, as for List.
func (m *DynamicRoutesState) Get(id string) (route routes.Route, found bool, err error) {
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

// groupRoutes are the routes of the group, nil without one and until it has started.
func (m *DynamicRoutesState) groupRoutes() cluster.GroupRoutes {
	if m.cluster == nil {
		return nil
	}
	return m.cluster.Routes()
}

// routesOfGroup reports whether this gateway has a group: its routes are
// then the routes of the group, and a change is a record.
func (m *DynamicRoutesState) routesOfGroup() bool {
	return m.groupRoutes() != nil
}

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

// Put checks a route, loads it into Caddy without downtime and makes
// it durable: the record of the group, or schild.db on a single gateway.
// It returns when Caddy serves the route and it is stored. A call that returns an
// error changed nothing (point 3 at the top of this file), unless the text says
// that the routes of before are not loaded again yet.
func (m *DynamicRoutesState) Put(ctx context.Context, route routes.Route) error {
	if err := route.Validate(); err != nil {
		return err
	}
	if !route.SchildOn() {
		return fmt.Errorf("route %q has schild: false: a route is always behind schild. A website without it is a site block with `schild off` in the Caddyfile", route.ID)
	}
	return m.changeRoute(route.ID, &route)
}

// Delete removes a declarative route: it loads the other routes, and
// makes the removal durable as Put does (in a group a tombstone). It returns
// os.ErrNotExist for a route this gateway does not have.
func (m *DynamicRoutesState) Delete(ctx context.Context, id string) error {
	return m.changeRoute(id, nil)
}

// changeRoute is Put (r set) and Delete (r nil).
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
		err = &routeError{refusal: ErrNotStored, cause: fmt.Errorf("%w. The change was loaded into Caddy, and the routes of before could not be loaded again (%v); the gateway tries until they run", err, loadErr)}
	}
	return err
}

package app

// The declarative routes of this gateway: the route API of the client
// dashboard (listRoutes, getRoute, putRoute, deleteRoute) and, in a group,
// the class routes (contracts/cluster.md section 5).
//
// What holds, and what settles a doubt:
//
//  1. In a group the records are the state. What this gateway holds (items,
//     routes.json) is its view of the records that are the state of the
//     class. The view is built from them again and again: at the start,
//     with every record taken (takeRoute), and by a look every second that
//     compares when the store changed, when a step failed, and every 30 s
//     anyway (syncRoutes, rebuildRoutesLocked). This gateway's own records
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
//     under mu the record and the view in one step, routes.json last. A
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
//     with that look (cluster.Node.PublishNew). A record of the group for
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
//     cluster.db (cluster.Node.CancelNew), written only when the store
//     holds no record of the id, in one step with that look. The call
//     answers once the note is stored. While the note is there the store
//     writes no handover of the id, and a start takes the route off the
//     view and the list whatever the two files say. The note goes once
//     both files are written without the route.
//
//  5. A gateway that was away longer than a removal is remembered drops its
//     records of the class at its start (cluster.Node.Stale). When a member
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
//  7. Loads. applyMu is held from the reading of the view to the end of its
//     load, so no load puts an older view in force after a newer one. A
//     record taken schedules a load 150 ms later, at the latest 1 s after
//     the first record that waits. The look loads again, with a wait that
//     doubles up to a minute, while the routes that run are not the view:
//     after a load that failed, after a start whose Caddyfile holds other
//     routes, after `schild ingress load` or a reload put another Caddyfile
//     in force. The routes are put behind the Caddyfile that runs, as the
//     gateway holds it in memory, without the routes schild wrote behind
//     it. That text is read and the new one put in force under the lock of
//     the ingress, so a load of the routes never puts back a Caddyfile that
//     another load replaced in between. What schild wrote is known by the
//     digest in its header line and by nothing else: a text that only looks
//     like it stays part of the Caddyfile.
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
// Lock order: applyMu, then mu. The handler of the class (takeRoute) runs
// in the goroutine of the sync, which holds the node's lock of one take at a
// time (takeMu) and no other lock of the node. With mu held this file calls
// the node only where the node takes its write or roster lock and gives it
// back (Get, State, Publish, PublishRemoval, PublishNew, CancelNew,
// CancelledNew, ForgetCancelled, CanWrite, Keep, Synced, Stale); it never
// calls what waits for a take (Resync, Take). Reading the Caddyfile and the
// load itself take the lock of the ingress and run without mu: a load holds
// that lock for as long as Caddy takes.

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
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
)

const (
	routesFileName = "routes.json"
	// routesHandoverFileName is the list of the routes this gateway held
	// before it had a group and has not handed over (point 4 above). It is
	// in the data directory and not in cluster.db: a new cluster directory
	// must not turn the routes of a former member into routes to hand over.
	routesHandoverFileName = "routes-handover.json"
	routeReloadDebounc     = 150 * time.Millisecond
	// routeReloadLatest bounds the debounce: records that keep arriving do
	// not put a load off for longer.
	routeReloadLatest = time.Second
	// routesLookEvery is how often a gateway looks whether its view, its
	// files and the routes that run are what they have to be (syncRoutes).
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

// The codes of a RouteError: a closed list.
const (
	// RouteInvalid: the route does not keep the bounds of contract/routes.
	RouteInvalid = "invalid"
	// RouteHostTaken: another route this gateway holds has one of the hosts.
	RouteHostTaken = "host_taken"
	// RouteNotStored: the change could not be made durable (the record of
	// the group, or routes.json on a single gateway). Nothing changed,
	// unless the text says that the routes of before are not loaded yet.
	RouteNotStored = "not_stored"
	// RouteUnreadable: routes.json is there and cannot be read.
	RouteUnreadable = "unreadable"
)

// RouteError is a refusal of PutRoute or DeleteRoute that is not a refusal
// of the load (IngressError) and not "no such route" (os.ErrNotExist).
type RouteError struct {
	Code string
	Err  error
}

func (e *RouteError) Error() string { return e.Err.Error() }
func (e *RouteError) Unwrap() error { return e.Err }

// RouteCode is the code, for a caller that cannot name the type.
func (e *RouteError) RouteCode() string { return e.Code }

// RouteCode is the code of err, "" when it has none.
func RouteCode(err error) string {
	var e *RouteError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// RouteConflict names a route that is held and not loaded, because a route
// whose record is earlier has one of its hosts.
type RouteConflict struct {
	ID     string `json:"id"`
	Host   string `json:"host"`
	HeldBy string `json:"held_by"`
}

// routeOrder is where the record of a route stands among the records of
// the class; the zero value: the route has no record.
type routeOrder struct {
	hlc    uint64
	origin string
}

// routeManager holds the declarative routes of this gateway. See the top of
// this file for what it guarantees and for the order of its locks.
type routeManager struct {
	applyMu sync.Mutex
	mu      sync.Mutex

	// items is the view; loaded: it was read from routes.json.
	items  map[string]routes.Route
	loaded bool
	// invalid is the rows of routes.json that do not keep the bounds of a
	// route, as they stand in the file (point 8).
	invalid []invalidRoute
	// order is the place of the record of each route of items.
	order map[string]routeOrder
	// gen moves with every change of items or order.
	gen uint64
	// fileStale: routes.json is not what items says; the look writes it.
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

	// What runs. loadedOK and loadedGen: the routes of items at gen are
	// loaded. loadKnown: the start looked at the Caddyfile in force.
	loadKnown bool
	loadedOK  bool
	loadedGen uint64
	loadFails int
	loadNext  time.Time
	// stopTimer stops the load a record scheduled.
	stopTimer func() bool
	// waitingSince is when the first record came whose load still waits.
	waitingSince time.Time
	// lost is what the last load left out (point 6), by route id.
	lost map[string]RouteConflict
	// noIngressSaid: the log said that this gateway loads no routes.
	// strangeSaid: it said that the Caddyfile holds route blocks that are
	// not this gateway's.
	noIngressSaid bool
	strangeSaid   bool

	// replaced: a call that is no load of the routes put a Caddyfile in
	// force (swapIngressOf), so the routes may not run any more.
	replaced atomic.Bool
}

// invalidRoute is a row of routes.json that does not keep the bounds of a
// route: its id as far as it could be read, and the row as it stands.
type invalidRoute struct {
	id  string
	raw json.RawMessage
}

// errNoIngress: this gateway runs no Caddyfile, so it loads no routes.
var errNoIngress = errors.New("ingress.caddyfile is not configured")

// testRouteLoad, in tests, takes the place of the load into Caddy for the
// gateways it answers for (handled): a process runs one Caddy, so two
// gateways of one test cannot both load routes.
var testRouteLoad atomic.Pointer[func(a *App, all []routes.Route) (handled bool, err error)]

// testRoutePublish, in tests, runs before a route record is written to the
// group; its error is the error of the write.
var testRoutePublish atomic.Pointer[func(a *App, id string, deleted bool) error]

// testRouteStore, in tests, runs before the two other steps of a call that
// touch cluster.db: step "probe" is the look before the load whether the
// store takes a write, step "cancel" the note that a route is not handed
// over. Its error is the error of the step.
var testRouteStore atomic.Pointer[func(a *App, step, id string) error]

// testRouteTake, in tests, runs when a record of a route another gateway
// wrote reaches this one (takeRoute): with put false before the lock of the
// routes is taken, when the record is in the store, and with put true after
// the record was put into the view.
var testRouteTake atomic.Pointer[func(a *App, id string, put bool)]

// testRouteSwap, in tests, runs in a load of the routes after the routes to
// load are decided and before the lock of the ingress is taken.
var testRouteSwap atomic.Pointer[func(a *App)]

// testRouteClock, in tests, gives the clock and the timer of the loads that
// records schedule on a gateway (scheduleLoadLocked); nil for the real ones.
var testRouteClock atomic.Pointer[func(a *App) (now func() time.Time, after func(d time.Duration, f func()) (stop func() bool))]

// ListRoutes returns all declarative routes this gateway holds sorted by
// ID. An error means that the routes are not known (routes.json or the
// notes of cluster.db cannot be read): never an empty list then.
func (a *App) ListRoutes() ([]routes.Route, error) {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	if err := a.ensureRoutesLocked(); err != nil {
		ratelog.Error(a.log, "routes: "+err.Error())
		return nil, err
	}
	out := make([]routes.Route, 0, len(a.routes.items))
	for _, r := range a.routes.items {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// GetRoute returns one declarative route by ID. An error means that the
// routes are not known, as for ListRoutes: never "no such route" then.
func (a *App) GetRoute(id string) (routes.Route, bool, error) {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	if err := a.ensureRoutesLocked(); err != nil {
		ratelog.Error(a.log, "routes: "+err.Error())
		return routes.Route{}, false, err
	}
	r, ok := a.routes.items[id]
	return r, ok, nil
}

// RouteConflicts names the routes this gateway holds and does not load,
// sorted by id: at its last load a route whose record is earlier had one of
// their hosts.
func (a *App) RouteConflicts() []RouteConflict {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	out := make([]RouteConflict, 0, len(a.routes.lost))
	for _, c := range a.routes.lost {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// routesOfGroup reports whether this gateway has a group: its routes are
// then the routes of the group, and a change is a record.
func (a *App) routesOfGroup() bool {
	return a.Cluster != nil
}

// PutRoute checks a route, loads it into Caddy without downtime and makes
// it durable: the record of the group, or routes.json on a single gateway.
// A call that returns an error changed nothing (point 3 at the top of this
// file).
func (a *App) PutRoute(ctx context.Context, r routes.Route) (IngressReload, error) {
	if err := r.Validate(); err != nil {
		return IngressReload{}, &RouteError{Code: RouteInvalid, Err: err}
	}
	return a.changeRoute(r.ID, &r)
}

// DeleteRoute removes a declarative route: it loads the other routes, and
// makes the removal durable as PutRoute does (in a group a tombstone).
func (a *App) DeleteRoute(ctx context.Context, id string) (IngressReload, error) {
	return a.changeRoute(id, nil)
}

// changeRoute is PutRoute (r set) and DeleteRoute (r nil).
func (a *App) changeRoute(id string, r *routes.Route) (IngressReload, error) {
	a.routes.applyMu.Lock()
	defer a.routes.applyMu.Unlock()
	a.routes.mu.Lock()
	if err := a.ensureRoutesLocked(); err != nil {
		a.routes.mu.Unlock()
		return IngressReload{}, err
	}
	// Before the first load: which blocks of the Caddyfile are schild's.
	a.knowLoadLocked()
	if r == nil {
		if _, ok := a.routes.items[id]; !ok {
			err := a.removeInvalidRouteLocked(id)
			a.routes.mu.Unlock()
			return IngressReload{}, err
		}
	} else if err := a.sharedHostLocked(*r); err != nil {
		a.routes.mu.Unlock()
		return IngressReload{}, err
	}
	// The view with the change, as it would be loaded.
	next := make(map[string]routes.Route, len(a.routes.items)+1)
	for k, v := range a.routes.items {
		next[k] = v
	}
	if r == nil {
		delete(next, id)
	} else {
		next[id] = *r
	}
	candidate, lost := resolveRoutes(next, a.routes.order)
	readAt := a.routes.gen
	err := a.probeStoreLocked(id, next)
	a.routes.mu.Unlock()
	if err != nil {
		// Nothing was loaded: the call changed nothing at any moment.
		return IngressReload{}, err
	}

	res, err := a.loadRoutes(candidate)
	if err != nil {
		return res, err
	}

	a.routes.mu.Lock()
	err = a.storeRouteLocked(id, r)
	if err == nil {
		// What runs is the view, unless a record came in during the load:
		// that one scheduled a load of its own.
		if a.routes.gen == readAt+1 {
			a.routes.loadedOK, a.routes.loadedGen = true, a.routes.gen
			a.routes.loadFails, a.routes.loadNext = 0, time.Time{}
			a.noteLostRoutesLocked(lost)
		}
		a.routes.mu.Unlock()
		return res, nil
	}
	a.routes.mu.Unlock()
	// Not durable: the routes of before run again, or the answer says that
	// they do not yet.
	if lerr := a.loadViewLocked(); lerr != nil {
		a.log.Error("routes: a change that could not be stored was loaded, and the routes of before could not be loaded again; trying until they run", "id", id, "err", lerr)
		err = &RouteError{Code: RouteNotStored, Err: fmt.Errorf("%w. The change was loaded into Caddy, and the routes of before could not be loaded again (%v); the gateway tries until they run", err, lerr)}
	}
	return IngressReload{}, err
}

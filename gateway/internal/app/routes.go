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
//     its hosts against the routes held, the load into Caddy, and then
//     under mu the record and the view in one step, routes.json last. A
//     call that is refused changes nothing: what it loaded is taken back.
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
//     comes back with a new cluster directory brings nothing back.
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
//     in force. The routes are put behind the Caddyfile in force (the sent
//     one, without the routes schild wrote behind it, else the file), not
//     behind the file whatever is in force.
//
//  8. A routes.json or a routes-handover.json that is there and cannot be
//     read is an error and never an empty list. While routes.json is
//     unreadable every call is refused and nothing is loaded or written;
//     while the list of the handover is unreadable nothing is handed over
//     and nothing given up.
//
// Lock order: applyMu, then mu. The handler of the class (takeRoute) runs
// in the goroutine of the sync, which holds the node's lock of one take at a
// time (takeMu) and no other lock of the node. With mu held this file calls
// the node only where the node takes its write or roster lock and gives it
// back (Get, State, Publish, PublishRemoval, PublishNew, Keep, Synced,
// Stale); it never calls what waits for a take (Resync, Take). Reading the
// Caddyfile and the load itself take the lock of the ingress and run
// without mu.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/ratelog"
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
	// the routes is not held for long.
	routesHandoverPerLook = 32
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
	timer     *time.Timer
	// waitingSince is when the first record came whose load still waits.
	waitingSince time.Time
	// lost is what the last load left out (point 6), by route id.
	lost map[string]RouteConflict
	// noIngressSaid: the log said that this gateway loads no routes.
	noIngressSaid bool

	// loading: a load of this manager runs; replaced: something else put a
	// Caddyfile in force (swapIngress), so the routes may not run any more.
	// runs: the last load of this manager put routes in force. The
	// Caddyfile on disk does not say so after a load that was not stored.
	loading  atomic.Bool
	replaced atomic.Bool
	runs     atomic.Bool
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

// loadRoutes puts the Caddyfile in force with the routes all behind it. A
// load that Caddy took and that the data directory does not hold
// (IngressNotStored) is a load: the routes run, and a start that reads the
// Caddyfile of before finds other routes in it than the view and loads
// again (startLoadLocked).
func (a *App) loadRoutes(all []routes.Route) (IngressReload, error) {
	if f := testRouteLoad.Load(); f != nil {
		if handled, err := (*f)(a, all); handled {
			return IngressReload{}, err
		}
	}
	merged, inForce, err := a.composeCaddyfile(all)
	if err != nil {
		return IngressReload{}, err
	}
	if len(all) == 0 && !inForce && !a.routes.runs.Load() {
		// No route to load and none that runs: no load is needed, and the
		// Caddyfile of schild.yaml stays the one in force, as a file.
		return IngressReload{}, nil
	}
	a.routes.loading.Store(true)
	defer a.routes.loading.Store(false)
	res, err := a.LoadIngress(merged, false)
	if IngressCode(err) == IngressNotStored {
		a.log.Warn("routes: the routes run, and the Caddyfile with them is not stored in the data directory; a start loads them again", "err", err)
		err = nil
	}
	if err == nil {
		a.routes.runs.Store(len(all) > 0)
	}
	return res, err
}

// routesHeader starts the part of a Caddyfile that schild wrote: the site
// blocks of the routes. routeMark starts each block (contract/routes).
const (
	routesHeader = "# schild-routes: the site blocks below are the declarative routes of this gateway. schild writes them, a change here is lost.\n"
	routeMark    = "# schild-route: "
)

// splitRoutes cuts a Caddyfile that loadRoutes composed into the text
// before the routes and the blocks of the routes. A Caddyfile of a build
// before the header has the mark of its first route in its place.
func splitRoutes(text []byte) (base, generated []byte) {
	at := lineIndex(text, []byte(routesHeader))
	skip := len(routesHeader)
	if at < 0 {
		at, skip = lineIndex(text, []byte(routeMark)), 0
	}
	if at < 0 {
		return text, nil
	}
	base, generated = text[:at], text[at+skip:]
	// The empty line composeCaddyfile put between the two.
	if bytes.HasSuffix(base, []byte("\n\n")) {
		base = base[:len(base)-1]
	}
	return base, generated
}

// lineIndex is the index of the first line of text that starts with prefix,
// below zero when there is none.
func lineIndex(text, prefix []byte) int {
	if bytes.HasPrefix(text, prefix) {
		return 0
	}
	if i := bytes.Index(text, append([]byte("\n"), prefix...)); i >= 0 {
		return i + 1
	}
	return -1
}

// routesInForce reads the Caddyfile in force: the text before the routes,
// and the blocks of the routes that schild wrote behind it at the last load
// (nil for none). Only a sent Caddyfile holds such blocks.
func (a *App) routesInForce() (base, generated []byte, err error) {
	cfg := a.Config()
	if cfg == nil || !cfg.CaddyIngress() {
		return nil, nil, errNoIngress
	}
	text, sent, err := CaddyfileInForce(cfg, a.dataDir)
	if err != nil {
		return nil, nil, err
	}
	if !sent {
		return text, nil, nil
	}
	base, generated = splitRoutes(text)
	return base, generated, nil
}

// composeCaddyfile puts the routes behind the Caddyfile in force. inForce:
// the Caddyfile in force holds routes that schild wrote.
func (a *App) composeCaddyfile(all []routes.Route) (text []byte, inForce bool, err error) {
	base, generated, err := a.routesInForce()
	if err != nil {
		return nil, false, err
	}
	inForce = generated != nil
	rendered := routes.RenderCaddyfile(all)
	if rendered == "" {
		return base, inForce, nil
	}
	out := make([]byte, 0, len(base)+len(routesHeader)+len(rendered)+2)
	out = append(out, base...)
	if len(base) > 0 && base[len(base)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, '\n')
	out = append(out, routesHeader...)
	out = append(out, rendered...)
	return out, inForce, nil
}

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

// ensureRoutesLocked reads routes.json and the list of the handover, once.
// A file that is there and cannot be read is an error, and the next call
// reads again: the view is never taken for empty then.
func (a *App) ensureRoutesLocked() error {
	if a.routes.loaded {
		return nil
	}
	items := map[string]routes.Route{}
	raw, err := os.ReadFile(a.routesPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return &RouteError{Code: RouteUnreadable, Err: fmt.Errorf("the routes of this gateway cannot be read: %w", err)}
	default:
		var list []routes.Route
		if err := json.Unmarshal(raw, &list); err != nil {
			return &RouteError{Code: RouteUnreadable, Err: fmt.Errorf("the routes of this gateway cannot be read: %s: %w. Repair the file, or move it away: a gateway of a group takes its routes from the group again", a.routesPath(), err)}
		}
		for _, r := range list {
			if err := r.Validate(); err != nil {
				a.log.Warn("routes: a route of routes.json does not keep the bounds of a route and is left out", "id", r.ID, "err", err)
				continue
			}
			items[r.ID] = r
		}
	}
	a.routes.items, a.routes.order, a.routes.loaded = items, map[string]routeOrder{}, true
	a.routes.gen++
	a.readRouteHandoverLocked()
	return nil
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
		return
	case err == nil:
		var f routesHandoverFile
		if err = json.Unmarshal(raw, &f); err == nil {
			for _, id := range f.Handover {
				if _, ok := a.routes.items[id]; ok {
					a.routes.handover[id] = true
				}
			}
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
	return os.Rename(tmp, path)
}

// saveRoutesLocked writes routes.json.
func (a *App) saveRoutesLocked() error {
	list := make([]routes.Route, 0, len(a.routes.items))
	for _, r := range a.routes.items {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err == nil {
		err = writeFileInPlace(a.routesPath(), append(raw, '\n'))
	}
	a.routes.fileStale = err != nil
	return err
}

// ListRoutes returns all declarative routes this gateway holds sorted by ID.
func (a *App) ListRoutes() []routes.Route {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	if err := a.ensureRoutesLocked(); err != nil {
		ratelog.Error(a.log, "routes: "+err.Error())
		return nil
	}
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
	if err := a.ensureRoutesLocked(); err != nil {
		ratelog.Error(a.log, "routes: "+err.Error())
		return routes.Route{}, false
	}
	r, ok := a.routes.items[id]
	return r, ok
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

// resolveRoutes decides which of the routes are loaded (point 6 at the top
// of this file): in the order of their records, a route is loaded unless a
// route before it that is loaded has one of its hosts.
func resolveRoutes(items map[string]routes.Route, order map[string]routeOrder) (load []routes.Route, lost map[string]RouteConflict) {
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
	if r == nil {
		if _, ok := a.routes.items[id]; !ok {
			a.routes.mu.Unlock()
			return IngressReload{}, os.ErrNotExist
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
	a.routes.mu.Unlock()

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
	if a.routesOfGroup() {
		// The removal of a route this gateway held before it had a group and
		// never handed over needs no record: the group does not know it.
		if !(r == nil && a.routes.handover[id]) {
			rec, err := a.publishRoute(id, r)
			if err != nil {
				return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("the record of route %q could not be written to the group, nothing was changed: %w", id, err)}
			}
			a.routes.order[id] = routeOrder{hlc: rec.HLC, origin: rec.Origin}
		}
		a.setRouteHandoverLocked(id, false)
	} else if a.routes.handoverStale || len(a.routes.handover) > 0 || fileExists(a.routesHandoverPath()) {
		// A gateway that had a group and runs without one: what a call sets
		// now is its own, to hand over when it has a group again.
		a.setRouteHandoverLocked(id, r != nil)
	}
	if r == nil {
		delete(a.routes.items, id)
		delete(a.routes.order, id)
	} else {
		a.routes.items[id] = *r
	}
	a.routes.gen++
	err := a.saveRoutesLocked()
	if a.routes.handoverStale {
		a.saveRouteHandoverLocked()
	}
	if err == nil {
		return nil
	}
	if a.routesOfGroup() {
		// The record is the state, and the view holds the change: the file
		// follows (syncRoutes), and a start builds the view from the records.
		a.log.Warn("routes: routes.json is not written, the record of the group holds the change; trying again", "id", id, "err", err)
		return nil
	}
	// A single gateway has nothing but the file.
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
	return &RouteError{Code: RouteNotStored, Err: fmt.Errorf("route %q could not be stored in %s, nothing was changed: %w", id, a.routesPath(), err)}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// loadViewLocked loads the view as it is. Called with applyMu held and mu
// not held.
func (a *App) loadViewLocked() error {
	a.routes.mu.Lock()
	a.routes.waitingSince = time.Time{}
	if err := a.ensureRoutesLocked(); err != nil {
		a.routes.mu.Unlock()
		return err
	}
	load, lost := resolveRoutes(a.routes.items, a.routes.order)
	gen := a.routes.gen
	a.noteLostRoutesLocked(lost)
	a.routes.mu.Unlock()

	_, err := a.loadRoutes(load)

	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	switch {
	case errors.Is(err, errNoIngress):
		// Nothing to load into: the routes are held and handed on.
		if !a.routes.noIngressSaid && len(load) > 0 {
			a.routes.noIngressSaid = true
			a.log.Info("routes: this gateway holds routes and loads none, schild.yaml has no ingress.caddyfile")
		}
		err = nil
		fallthrough
	case err == nil:
		a.routes.loadedOK, a.routes.loadedGen = true, gen
		a.routes.loadFails, a.routes.loadNext = 0, time.Time{}
	default:
		a.routes.loadedOK = false
		a.routes.loadFails++
		a.routes.loadNext = time.Now().Add(routeRetryWait(a.routes.loadFails))
	}
	return err
}

// routeRetryWait is the wait after the nth failure in a row.
func routeRetryWait(n int) time.Duration {
	d := routesLookEvery
	for i := 1; i < n && d < routeRetryMax; i++ {
		d *= 2
	}
	if d > routeRetryMax {
		d = routeRetryMax
	}
	return d
}

// noteLostRoutesLocked keeps which routes a load leaves out and says in the
// log what changed since the load before.
func (a *App) noteLostRoutesLocked(lost map[string]RouteConflict) {
	for id, c := range lost {
		if a.routes.lost[id] != c {
			a.log.Warn("routes: a route is held and not loaded, another route has one of its hosts and its record is earlier. Remove one of the two routes, or give one of them other hosts",
				"id", id, "host", c.Host, "held_by", c.HeldBy)
		}
	}
	for id := range a.routes.lost {
		if _, still := lost[id]; !still {
			if _, held := a.routes.items[id]; held {
				a.log.Info("routes: a route that was not loaded is loaded now, no other route has its hosts any more", "id", id)
			}
		}
	}
	a.routes.lost = lost
}

// applyRoutes loads the view when it is not what runs: the load a record
// scheduled (takeRoute), and the load of the look (syncRoutes).
func (a *App) applyRoutes() {
	a.routes.applyMu.Lock()
	defer a.routes.applyMu.Unlock()
	a.routes.mu.Lock()
	done := a.routes.loaded && a.routes.loadedOK && a.routes.loadedGen == a.routes.gen
	if done {
		a.routes.waitingSince = time.Time{}
	}
	a.routes.mu.Unlock()
	if done {
		return
	}
	if err := a.loadViewLocked(); err != nil {
		ratelog.Warn(a.log, "routes: the routes this gateway holds are not loaded, it runs what it ran before; trying again", "err", err)
	}
}

// scheduleLoadLocked schedules the load of the view after a record: 150 ms
// after the last one, and at the latest routeReloadLatest after the first
// one that waits.
func (a *App) scheduleLoadLocked() {
	now := time.Now()
	if a.routes.waitingSince.IsZero() {
		a.routes.waitingSince = now
	}
	wait := routeReloadDebounc
	if left := a.routes.waitingSince.Add(routeReloadLatest).Sub(now); left < wait {
		wait = max(left, 0)
	}
	if a.routes.timer != nil {
		a.routes.timer.Stop()
	}
	a.routes.timer = time.AfterFunc(wait, a.applyRoutes)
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
// of the class (points 1, 4 and 5 at the top of this file) and reports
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

// handOverRoutesLocked writes the records of the routes this gateway held
// before it had a group, each only when the group has no record of its id.
// Called on a gateway that is in step.
func (a *App) handOverRoutesLocked(now time.Time) {
	if len(a.routes.handover) == 0 || a.routes.handoverErr != nil || now.Before(a.routes.handoverNext) {
		return
	}
	ids := make([]string, 0, len(a.routes.handover))
	for id := range a.routes.handover {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > routesHandoverPerLook {
		ids = ids[:routesHandoverPerLook]
	}
	written := 0
	for _, id := range ids {
		r, ok := a.routes.items[id]
		if !ok {
			a.setRouteHandoverLocked(id, false)
			continue
		}
		rec, err := a.handOverRoute(r)
		switch {
		case err == nil:
			a.routes.order[id] = routeOrder{hlc: rec.HLC, origin: rec.Origin}
			a.routes.gen++
			a.setRouteHandoverLocked(id, false)
			written++
			continue
		case errors.Is(err, cluster.ErrHeld):
			// The group got a record of the id in the meantime: the look
			// puts that one in and ends the handover of this route.
			a.routes.stale = true
			continue
		}
		a.routes.handoverFails++
		a.routes.handoverNext = now.Add(routeRetryWait(a.routes.handoverFails))
		ratelog.Warn(a.log, "routes: a route this gateway held before it had a group is not handed over, trying again", "id", id, "err", err)
		break
	}
	if written > 0 {
		a.routes.handoverFails = 0
		a.log.Info("routes: this gateway handed over routes it held before it had a group", "routes", written, "left", len(a.routes.handover))
	}
}

// startLoadLocked looks, once after the start, whether the Caddyfile in
// force holds the routes of the view. A start reads the Caddyfile of the
// last load that was stored, and the view may have changed since: by a
// record taken right before the stop, or by a load that was not stored.
func (a *App) startLoadLocked() {
	a.routes.loadKnown = true
	_, generated, err := a.routesInForce()
	if err != nil {
		return // the first load says what is wrong
	}
	load, _ := resolveRoutes(a.routes.items, a.routes.order)
	if string(generated) == routes.RenderCaddyfile(load) {
		a.routes.loadedOK, a.routes.loadedGen = true, a.routes.gen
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
	if a.routes.fileStale {
		if err := a.saveRoutesLocked(); err != nil {
			ratelog.Warn(a.log, "routes: routes.json is not written, trying again", "err", err)
		}
	}
	if a.routes.handoverStale {
		a.saveRouteHandoverLocked()
	}
	if !a.routes.loadKnown {
		a.startLoadLocked()
	}
	if a.routes.replaced.Swap(false) {
		a.routes.loadedOK = false
	}
	load := (!a.routes.loadedOK || a.routes.loadedGen != a.routes.gen) && a.routes.waitingSince.IsZero() && !now.Before(a.routes.loadNext)
	a.routes.mu.Unlock()
	if load {
		a.applyRoutes()
	}
}

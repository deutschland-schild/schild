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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// loadRoutes puts the Caddyfile that runs in force again with the routes all
// behind it. A load that Caddy took and that the data directory does not
// hold (IngressNotStored) is a load: the routes run, and a start that reads
// the Caddyfile of before finds other routes in it than the view and loads
// again (startLoad).
func (a *App) loadRoutes(all []routes.Route) (IngressReload, error) {
	if f := testRouteLoad.Load(); f != nil {
		if handled, err := (*f)(a, all); handled {
			return IngressReload{}, err
		}
	}
	if cfg := a.Config(); cfg == nil || !cfg.CaddyIngress() {
		return IngressReload{}, errNoIngress
	}
	rendered := routes.RenderCaddyfile(all)
	if f := testRouteSwap.Load(); f != nil {
		(*f)(a)
	}
	res, err := a.swapIngressOf(nil, func(inForce []byte, legacyRoutes string) ([]byte, bool) {
		base, generated := splitRoutes(inForce, legacyRoutes)
		if rendered == "" && generated == nil {
			// No route to load and none that runs: no load is needed, and
			// the Caddyfile stays the one in force.
			return nil, true
		}
		return composeRoutes(base, rendered), false
	}, fromRoutes, false, false, nil)
	if IngressCode(err) == IngressNotStored {
		a.log.Warn("routes: the routes run, and the Caddyfile with them is not stored in the data directory; a start loads them again", "err", err)
		err = nil
	}
	return res, err
}

// The part of a Caddyfile that schild wrote starts with a header line: the
// site blocks of the routes follow it to the end of the text. The line
// carries the SHA-256 of everything behind it, so that only a text schild
// wrote is taken for one: a comment of the operator that looks like the
// line, or blocks that were changed by hand, stay part of the Caddyfile.
// routeMark starts each block (contract/routes).
const (
	routesHeaderStart = "# schild-routes: sha256="
	routesHeaderEnd   = " the site blocks below are the declarative routes of this gateway. schild writes them, a change here is lost.\n"
	routeMark         = "# schild-route: "
)

// routesHeader is the header line for the blocks rendered.
func routesHeader(rendered string) string {
	sum := sha256.Sum256([]byte(rendered))
	return routesHeaderStart + hex.EncodeToString(sum[:]) + routesHeaderEnd
}

// splitRoutes cuts a Caddyfile that loadRoutes composed into the text
// before the routes and the blocks of the routes; generated is nil when
// there are none. The blocks are known by the header line whose digest is
// the digest of the text behind it. A build before the header line put the
// blocks behind the Caddyfile as they are: such blocks are known only when
// they are, byte for byte, legacyRoutes, the routes this gateway holds
// (routesInForce). Everything else is the Caddyfile of the operator.
func splitRoutes(text []byte, legacyRoutes string) (base, generated []byte) {
	at, skip := -1, 0
	for from := 0; from < len(text); {
		i := lineIndex(text[from:], []byte(routesHeaderStart))
		if i < 0 {
			break
		}
		i += from
		end := bytes.IndexByte(text[i:], '\n')
		if end < 0 {
			break
		}
		next := i + end + 1
		if next < len(text) && string(text[i:next]) == routesHeader(string(text[next:])) {
			at, skip = i, next-i
			break
		}
		from = next
	}
	if at < 0 && legacyRoutes != "" && bytes.HasSuffix(text, []byte(legacyRoutes)) {
		if i := len(text) - len(legacyRoutes); i == 0 || text[i-1] == '\n' {
			at = i
		}
	}
	if at < 0 {
		return text, nil
	}
	base, generated = text[:at], text[at+skip:]
	// The empty line composeRoutes put between the two.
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

// composeRoutes puts the blocks rendered behind the Caddyfile base.
func composeRoutes(base []byte, rendered string) []byte {
	if rendered == "" {
		return base
	}
	header := routesHeader(rendered)
	out := make([]byte, 0, len(base)+len(header)+len(rendered)+2)
	out = append(out, base...)
	if len(base) > 0 && base[len(base)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, '\n')
	out = append(out, header...)
	out = append(out, rendered...)
	return out
}

// routesInForce reads the blocks of the routes that schild wrote behind the
// Caddyfile that runs (nil for none). view is the blocks of the routes this
// gateway holds: blocks of a build before the header line are taken for
// schild's when they are view, and from then on (legacyRoutes). strange:
// the Caddyfile holds lines that start like a block of a route, and they
// are not known as schild's.
func (a *App) routesInForce(view string) (generated []byte, strange bool, err error) {
	if cfg := a.Config(); cfg == nil || !cfg.CaddyIngress() {
		return nil, false, errNoIngress
	}
	a.ingress.mu.Lock()
	defer a.ingress.mu.Unlock()
	text, err := a.textInForceLocked()
	if err != nil {
		return nil, false, err
	}
	base, generated := splitRoutes(text, a.ingress.legacyRoutes)
	if generated == nil && view != "" {
		if _, generated = splitRoutes(text, view); generated != nil {
			a.ingress.legacyRoutes = view
			return generated, false, nil
		}
	}
	return generated, lineIndex(base, []byte(routeMark)) >= 0, nil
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
// the routes sorted by id, then the rows that do not keep the bounds, as
// they stood in the file.
func routesFileOf(items map[string]routes.Route, invalid []invalidRoute) ([]byte, error) {
	list := make([]routes.Route, 0, len(items))
	for _, r := range items {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	rows := make([]json.RawMessage, 0, len(list)+len(invalid))
	for _, r := range list {
		row, err := json.Marshal(r)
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
	raw, err := routesFileOf(a.routes.items, a.routes.invalid)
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
	raw, err := routesFileOf(next, left)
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
// of a route out of the file (point 8 at the top of this file). They were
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
// (point 4 at the top of this file).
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
	a.knowLoadLocked()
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
	clock, after := time.Now, func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }
	if f := testRouteClock.Load(); f != nil {
		if c, t := (*f)(a); c != nil {
			clock, after = c, t
		}
	}
	now := clock()
	if a.routes.waitingSince.IsZero() {
		a.routes.waitingSince = now
	}
	wait := routeReloadDebounc
	if left := a.routes.waitingSince.Add(routeReloadLatest).Sub(now); left < wait {
		wait = max(left, 0)
	}
	if a.routes.stopTimer != nil {
		a.routes.stopTimer()
	}
	a.routes.stopTimer = after(wait, a.applyRoutes)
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
//
// A write that fails does not end the look: the routes behind it are
// written, and the next look starts behind the last route that failed. So
// one route that cannot be written for good does not hold up the others,
// with more routes than one look takes or with fewer.
func (a *App) handOverRoutesLocked(now time.Time) {
	if len(a.routes.handover) == 0 || a.routes.handoverErr != nil || now.Before(a.routes.handoverNext) {
		return
	}
	ids := make([]string, 0, len(a.routes.handover))
	for id := range a.routes.handover {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// From the first id behind the one that failed last, around the list.
	from := sort.SearchStrings(ids, a.routes.handoverAfter)
	if from < len(ids) && ids[from] == a.routes.handoverAfter {
		from++
	}
	ids = append(ids[from:len(ids):len(ids)], ids[:from]...)
	if len(ids) > routesHandoverPerLook {
		ids = ids[:routesHandoverPerLook]
	}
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

// knowLoadLocked runs startLoad when it did not run yet. Called with mu
// held; it gives mu back for the look and takes it again.
func (a *App) knowLoadLocked() {
	if a.routes.loadKnown {
		return
	}
	a.routes.mu.Unlock()
	a.startLoad()
	a.routes.mu.Lock()
}

// startLoad looks, once after the start, whether the Caddyfile in force
// holds the routes of the view. A start reads the Caddyfile of the last
// load that was stored, and the view may have changed since: by a record
// taken right before the stop, or by a load that was not stored. Called
// without mu: reading the Caddyfile waits for a load that runs.
func (a *App) startLoad() {
	a.routes.mu.Lock()
	load, _ := resolveRoutes(a.routes.items, a.routes.order)
	gen := a.routes.gen
	a.routes.mu.Unlock()
	view := routes.RenderCaddyfile(load)
	generated, strange, err := a.routesInForce(view)
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	a.routes.loadKnown = true
	if err != nil {
		return // the first load says what is wrong
	}
	if strange && !a.routes.strangeSaid {
		a.routes.strangeSaid = true
		a.log.Warn("routes: the Caddyfile in force holds site blocks marked as routes (# schild-route:) that are not the routes this gateway holds and that it did not write as they stand. It keeps them as part of the Caddyfile and puts its routes behind them. When Caddy then refuses the load because a site is there twice, send the Caddyfile without these blocks (schild ingress load), or go back to the file (schild ingress reload -file)")
	}
	if string(generated) == view && a.routes.gen == gen {
		a.routes.loadedOK, a.routes.loadedGen = true, gen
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
				// If syncRoutes saw a new record before takeRoute ran,
				// putRouteRecordLocked in takeRoute will report no change.
				// Schedule the debounced load here so the timer is pushed
				// out (and not skipped or left firing early).
				a.scheduleLoadLocked()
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
	if node := a.Cluster; node != nil {
		a.forgetRouteCancelsLocked(node)
	}
	a.knowLoadLocked()
	if a.routes.replaced.Swap(false) {
		a.routes.loadedOK = false
	}
	load := (!a.routes.loadedOK || a.routes.loadedGen != a.routes.gen) && a.routes.waitingSince.IsZero() && !now.Before(a.routes.loadNext)
	a.routes.mu.Unlock()
	if load {
		a.applyRoutes()
	}
}

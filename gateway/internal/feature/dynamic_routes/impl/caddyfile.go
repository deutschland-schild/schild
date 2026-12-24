package impl

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// loadRoutes puts the Caddyfile that runs in force again with the routes all
// behind it. The caller holds loadLock, so one load of the routes runs at a
// time.
func (m *DynamicRoutesState) loadRoutes(all []routes.Route) error {
	if f := testRouteLoad.Load(); f != nil {
		if handled, err := (*f)(m.core.DataDir, all); handled {
			return err
		}
	}
	if !m.core.Config().CaddyIngress() {
		return errNoIngress
	}
	if f := testRouteSwap.Load(); f != nil {
		(*f)(m.core.DataDir)
	}
	loaded, err := m.core.Caddyfile.LoadSiteBlocks(routes.RenderCaddyfile(all))
	if err != nil {
		return err
	}
	if loaded {
		m.core.Log.Info("routes loaded", "routes", len(all), "websites", len(m.core.Websites().Websites))
	}
	return nil
}

// CaddyfileOfStoredRoutes is the Caddyfile config of the routes in dataDir, which
// every start and reload puts behind the Caddyfile of the operator.
//
// It runs in the process of `schild reload` too, without the records of the
// group: the table holds the routes in the order of their records, so a
// route that shares a host with an earlier one is left out here as well
// (point 6 at the top of dynamic_routes_state.go).
//
// A gateway that starts for the first time has no schild.db and no routes. One that starts
// after an update upgrades schild.db only when its modules are built, which is later than
// this: it starts without the routes, and the look loads them.
func CaddyfileOfStoredRoutes(dataDir string) (string, error) {
	database, err := storage.OpenForReading(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if errors.Is(err, store.ErrNeedsUpgrade) {
		return "", errors.New("the routes are not read yet: the start upgrades schild.db first, and loads them a moment later")
	}
	if err != nil {
		return "", fmt.Errorf("the routes cannot be read: %w", err)
	}
	defer database.Close()
	rows, err := readStoredRoutes(database)
	if err != nil {
		return "", fmt.Errorf("the routes cannot be read: %w", err)
	}
	items, order := map[string]routes.Route{}, map[string]routeOrder{}
	for i, row := range rows {
		if row.breaksBounds != nil {
			continue // the gateway names it in its log (ensureRoutesLocked)
		}
		items[row.stored.ID], order[row.stored.ID] = row.route, routeOrder{hlc: uint64(i) + 1}
	}
	load, _ := resolveRoutes(items, order)
	return routes.RenderCaddyfile(load), nil
}

// loadViewLocked loads the view as it is. Called with loadLock held and viewLock
// not held.
func (m *DynamicRoutesState) loadViewLocked() error {
	m.viewLock.Lock()
	m.waitingSince = time.Time{}
	if err := m.ensureRoutesLocked(); err != nil {
		m.viewLock.Unlock()
		return err
	}
	m.knowLoadLocked()
	load, notLoaded := resolveRoutes(m.view, m.order)
	version := m.viewVersion
	m.noteNotLoadedRoutesLocked(notLoaded)
	m.viewLock.Unlock()

	err := m.loadRoutes(load)

	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	switch {
	case errors.Is(err, errNoIngress):
		// Nothing to load into: the routes are held and handed on.
		if !m.noIngressSaid && len(load) > 0 {
			m.noIngressSaid = true
			m.core.Log.Info("routes: this gateway holds routes and loads none, schild.yaml has no ingress.caddyfile")
		}
		err = nil
		fallthrough
	case err == nil:
		m.loadedOK, m.loadedVersion = true, version
		m.loadFails, m.loadNext = 0, time.Time{}
	default:
		m.loadedOK = false
		m.loadFails++
		m.loadNext = time.Now().Add(routeRetryWait(m.loadFails))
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

// noteNotLoadedRoutesLocked keeps which routes a load leaves out and says in the
// log what changed since the load before.
func (m *DynamicRoutesState) noteNotLoadedRoutesLocked(notLoaded map[string]RouteConflict) {
	for id, conflict := range notLoaded {
		if m.notLoaded[id] != conflict {
			m.core.Log.Warn("routes: a route is held and not loaded, another route has one of its hosts and its record is earlier. Remove one of the two routes, or give one of them other hosts",
				"id", id, "host", conflict.Host, "held_by", conflict.HeldBy)
		}
	}
	for id := range m.notLoaded {
		if _, still := notLoaded[id]; !still {
			if _, held := m.view[id]; held {
				m.core.Log.Info("routes: a route that was not loaded is loaded now, no other route has its hosts any more", "id", id)
			}
		}
	}
	m.notLoaded = notLoaded
}

// applyRoutes loads the view when it is not what runs: the load a record
// scheduled (TakeGroupRoute), and the load of the look (look).
func (m *DynamicRoutesState) applyRoutes() {
	m.loadLock.Lock()
	defer m.loadLock.Unlock()
	m.viewLock.Lock()
	done := m.loaded && m.loadedOK && m.loadedVersion == m.viewVersion
	if done {
		m.waitingSince = time.Time{}
	}
	m.viewLock.Unlock()
	if done {
		return
	}
	if err := m.loadViewLocked(); err != nil {
		ratelog.Warn(m.core.Log, "routes: the routes this gateway holds are not loaded, it runs what it ran before; trying again", "err", err)
	}
}

// scheduleLoadLocked schedules the load of the view after a record: 150 ms
// after the last one, and at the latest routeReloadLatest after the first
// one that waits.
func (m *DynamicRoutesState) scheduleLoadLocked() {
	clock, after := time.Now, func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }
	if f := testRouteClock.Load(); f != nil {
		if c, t := (*f)(m.core.DataDir); c != nil {
			clock, after = c, t
		}
	}
	now := clock()
	if m.waitingSince.IsZero() {
		m.waitingSince = now
	}
	wait := routeReloadDebounce
	if left := m.waitingSince.Add(routeReloadLatest).Sub(now); left < wait {
		wait = max(left, 0)
	}
	if m.stopTimer != nil {
		m.stopTimer()
	}
	m.stopTimer = after(wait, m.applyRoutes)
}

// knowLoadLocked runs startLoad when it did not run yet. Called with viewLock
// held; it gives viewLock back for the look and takes it again.
func (m *DynamicRoutesState) knowLoadLocked() {
	if m.loadKnown {
		return
	}
	m.viewLock.Unlock()
	m.startLoad()
	m.viewLock.Lock()
}

// startLoad looks whether the routes of the view run: once in each config,
// after a start and after a reload. Both take them from schild.db, and the view may have
// changed since, by a record of the group or a call.
func (m *DynamicRoutesState) startLoad() {
	m.viewLock.Lock()
	defer m.viewLock.Unlock()
	load, _ := resolveRoutes(m.view, m.order)
	running, ok := m.core.Caddyfile.AddedSiteBlocks()
	if !ok {
		return // Caddy has not started its first config yet: look again
	}
	m.loadKnown = true
	if m.loadedOK = running == routes.RenderCaddyfile(load); m.loadedOK {
		m.loadedVersion = m.viewVersion
	}
}

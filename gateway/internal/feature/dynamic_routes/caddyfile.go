package dynamic_routes

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
)

// loadRoutes puts the Caddyfile that runs in force again with the routes all
// behind it. The caller holds applyMu, so one load of the routes runs at a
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
	loaded, err := m.core.Caddyfile.LoadAdditional(routes.RenderCaddyfile(all))
	if err != nil {
		return err
	}
	if loaded {
		m.core.Log.Info("routes loaded", "routes", len(all), "websites", len(m.core.Sites.View().Websites()))
	}
	return nil
}

// Caddyfile is the Caddyfile config of the routes in dataDir, which
// every start and reload puts behind the Caddyfile of the operator.
//
// It runs in the process of `schild reload` too, without the records of the
// group: routes.json holds the routes in the order of their records, so a
// route that shares a host with an earlier one is left out here as well
// (point 6 at the top of routes.go).
func Caddyfile(dataDir string) (string, error) {
	path := filepath.Join(dataDir, routesFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("the routes cannot be read: %w", err)
	}
	var rows []routes.Route
	if err := json.Unmarshal(raw, &rows); err != nil {
		return "", fmt.Errorf("the routes cannot be read: %s: %w", path, err)
	}
	items, order := map[string]routes.Route{}, map[string]routeOrder{}
	for i, r := range rows {
		if r.Validate() != nil {
			continue // the gateway names it in its log (ensureRoutesLocked)
		}
		items[r.ID], order[r.ID] = r, routeOrder{hlc: uint64(i) + 1}
	}
	load, _ := resolveRoutes(items, order)
	return routes.RenderCaddyfile(load), nil
}

// loadViewLocked loads the view as it is. Called with applyMu held and mu
// not held.
func (m *DynamicRoutesState) loadViewLocked() error {
	m.mu.Lock()
	m.waitingSince = time.Time{}
	if err := m.ensureRoutesLocked(); err != nil {
		m.mu.Unlock()
		return err
	}
	m.knowLoadLocked()
	load, lost := resolveRoutes(m.items, m.order)
	gen := m.gen
	m.noteLostRoutesLocked(lost)
	m.mu.Unlock()

	err := m.loadRoutes(load)

	m.mu.Lock()
	defer m.mu.Unlock()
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
		m.loadedOK, m.loadedGen = true, gen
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

// noteLostRoutesLocked keeps which routes a load leaves out and says in the
// log what changed since the load before.
func (m *DynamicRoutesState) noteLostRoutesLocked(lost map[string]RouteConflict) {
	for id, c := range lost {
		if m.lost[id] != c {
			m.core.Log.Warn("routes: a route is held and not loaded, another route has one of its hosts and its record is earlier. Remove one of the two routes, or give one of them other hosts",
				"id", id, "host", c.Host, "held_by", c.HeldBy)
		}
	}
	for id := range m.lost {
		if _, still := lost[id]; !still {
			if _, held := m.items[id]; held {
				m.core.Log.Info("routes: a route that was not loaded is loaded now, no other route has its hosts any more", "id", id)
			}
		}
	}
	m.lost = lost
}

// applyRoutes loads the view when it is not what runs: the load a record
// scheduled (TakeGroupRoute), and the load of the look (look).
func (m *DynamicRoutesState) applyRoutes() {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	done := m.loaded && m.loadedOK && m.loadedGen == m.gen
	if done {
		m.waitingSince = time.Time{}
	}
	m.mu.Unlock()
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
	wait := routeReloadDebounc
	if left := m.waitingSince.Add(routeReloadLatest).Sub(now); left < wait {
		wait = max(left, 0)
	}
	if m.stopTimer != nil {
		m.stopTimer()
	}
	m.stopTimer = after(wait, m.applyRoutes)
}

// knowLoadLocked runs startLoad when it did not run yet. Called with mu
// held; it gives mu back for the look and takes it again.
func (m *DynamicRoutesState) knowLoadLocked() {
	if m.loadKnown {
		return
	}
	m.mu.Unlock()
	m.startLoad()
	m.mu.Lock()
}

// startLoad looks whether the routes of the view run: once in each config,
// after a start and after a reload. Both take them from routes.json, and the view may have
// changed since, by a record of the group or a call.
func (m *DynamicRoutesState) startLoad() {
	m.mu.Lock()
	defer m.mu.Unlock()
	load, _ := resolveRoutes(m.items, m.order)
	running, ok := m.core.Caddyfile.Additional()
	if !ok {
		return // Caddy has not started its first config yet: look again
	}
	m.loadKnown = true
	if m.loadedOK = running == routes.RenderCaddyfile(load); m.loadedOK {
		m.loadedGen = m.gen
	}
}

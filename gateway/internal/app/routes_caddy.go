package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
)

// loadRoutes puts the Caddyfile that runs in force again with the routes all
// behind it. The caller holds applyMu, so one load of the routes runs at a
// time.
func (a *App) loadRoutes(all []routes.Route) error {
	if f := testRouteLoad.Load(); f != nil {
		if handled, err := (*f)(a, all); handled {
			return err
		}
	}
	cfg := a.Config()
	if cfg == nil || !cfg.CaddyIngress() {
		return errNoIngress
	}
	if f := testRouteSwap.Load(); f != nil {
		(*f)(a)
	}
	// A reload holds accessMu until it is done, so the load starts from what
	// runs. The module schild takes accessMu for its own check: the lock is
	// given back before Caddy loads, and a config that came in between makes
	// this load fail (Caddyfile.Replaces).
	a.accessMu.Lock()
	unlock := sync.OnceFunc(a.accessMu.Unlock)
	defer unlock()
	running := a.ingress.now()
	if running.json == nil || a.Draining() {
		return errors.New("this gateway is starting or stopping")
	}
	rendered := routes.RenderCaddyfile(all)
	if rendered == running.additional {
		return nil
	}
	n, err := readCaddyfile(cfg, a.dataDir, a.Sites.View(), running.text, rendered)
	if err != nil {
		return err
	}
	// A route opens no other port than the Caddyfile of the operator.
	if err := sameListeners(running.json, n.ing.JSON); err != nil {
		return err
	}
	unlock()
	if err := a.loadThroughCaddy(n, running.sha); err != nil {
		return fmt.Errorf("load the routes: %w", err)
	}
	a.log.Info("routes loaded", "routes", len(all), "websites", len(n.view.Websites()))
	return nil
}

// additionalCaddyfile is the Caddyfile config of the routes in dataDir, which
// every start and reload puts behind the Caddyfile of the operator.
//
// It runs in the process of `schild reload` too, without the records of the
// group: routes.json holds the routes in the order of their records, so a
// route that shares a host with an earlier one is left out here as well
// (point 6 at the top of routes.go).
//
// TEMPORARY: it becomes the answer of the module dynamic_routes (RFC-0153,
// phase 4), and the caller asks every module.
func additionalCaddyfile(dataDir string) (string, error) {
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

	err := a.loadRoutes(load)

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

// startLoad looks whether the routes of the view run: once after the start,
// and after a reload. Both take them from routes.json, and the view may have
// changed since, by a record of the group or a call.
func (a *App) startLoad() {
	a.routes.mu.Lock()
	defer a.routes.mu.Unlock()
	load, _ := resolveRoutes(a.routes.items, a.routes.order)
	running := a.ingress.now()
	if running.json == nil {
		return // Caddy has not started its first config yet: look again
	}
	a.routes.loadKnown = true
	if a.routes.loadedOK = running.additional == routes.RenderCaddyfile(load); a.routes.loadedOK {
		a.routes.loadedGen = a.routes.gen
	}
}

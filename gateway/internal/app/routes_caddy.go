package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
)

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
	a.ingress.calls.Lock()
	defer a.ingress.calls.Unlock()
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
		a.log.Warn("routes: the Caddyfile in force holds site blocks marked as routes (# schild-route:) that are not the routes this gateway holds and that it did not write as they stand. It keeps them as part of the Caddyfile and puts its routes behind them. When Caddy then refuses the load because a site is there twice, send the Caddyfile without these blocks (schild ingress load), or go back to the file (schild ingress reload --file)")
	}
	if string(generated) == view && a.routes.gen == gen {
		a.routes.loadedOK, a.routes.loadedGen = true, gen
	}
}

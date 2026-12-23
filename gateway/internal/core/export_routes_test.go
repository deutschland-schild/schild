//go:build !release

package core

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
	dynamic_routes_contract "github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
	dynamic_routes "github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/impl"
)

// RouteLoads is what a gateway of a test did in place of loading its routes
// into Caddy (FakeRouteLoads).
type RouteLoads struct {
	mu          sync.Mutex
	n           int
	last        string
	real        bool
	failPublish int
	failIDs     map[string]bool
	failSteps   map[string]int
	attempts    int
	before      func(id string)
	beforeStore func(step, id string)
	onTake      func(id string, put bool)
	onLoad      func()
	clock       *RouteClock
}

// OnTake sets what runs on this gateway when a record of a route another
// gateway wrote reaches it: with put false once the record is in its store,
// before the gateway takes the lock of its routes for it, and with put true
// once the gateway put the record into its view.
func (l *RouteLoads) OnTake(f func(id string, put bool)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onTake = f
}

// Taken returns a channel that is closed when the next record of route id
// reaches this gateway: put false, once it is in its store; put true, once
// the gateway put it into its view. It takes the place of OnTake.
func (l *RouteLoads) Taken(id string, put bool) <-chan struct{} {
	ch := make(chan struct{})
	var once sync.Once
	l.OnTake(func(got string, was bool) {
		if got == id && was == put {
			once.Do(func() { close(ch) })
		}
	})
	return ch
}

// BeforeStore sets what runs on this gateway right before a step of
// FailStore, with the lock of its routes held for step "cancel".
func (l *RouteLoads) BeforeStore(f func(step, id string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.beforeStore = f
}

// FailPublishOf makes every write of the record of route id fail on this
// gateway (on true) or pass again.
func (l *RouteLoads) FailPublishOf(id string, on bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failIDs == nil {
		l.failIDs = map[string]bool{}
	}
	l.failIDs[id] = on
}

// FailStore makes the next n steps of a kind fail on this gateway: "probe"
// is the look of a call, before it loads, whether cluster.db takes a write;
// "cancel" is the note that a route removed before its handover is not
// handed over.
func (l *RouteLoads) FailStore(step string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failSteps == nil {
		l.failSteps = map[string]int{}
	}
	l.failSteps[step] = n
}

// RouteClock is a clock a test moves, for the loads that records schedule
// on a gateway (RouteLoads.Clock): the debounce runs on it, so a test says
// when a record came and when a load ran, whatever the machine does.
type RouteClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*routeTimer
}

type routeTimer struct {
	at   time.Time
	f    func()
	done bool
}

// NewRouteClock is a clock that stands at a fixed time.
func NewRouteClock() *RouteClock {
	return &RouteClock{now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
}

// Now is the time of the clock.
func (c *RouteClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *RouteClock) after(d time.Duration, f func()) (stop func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &routeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.done
		t.done = true
		return was
	}
}

// Advance moves the clock by d and runs, in the goroutine of the caller,
// every timer that is due then, in the order of their times.
func (c *RouteClock) Advance(d time.Duration) {
	c.mu.Lock()
	end := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var next *routeTimer
		for _, t := range c.timers {
			if !t.done && !t.at.After(end) && (next == nil || t.at.Before(next.at)) {
				next = t
			}
		}
		if next == nil {
			c.now = end
			c.mu.Unlock()
			return
		}
		next.done = true
		c.now = next.at
		c.mu.Unlock()
		next.f()
	}
}

// Clock makes the loads that records schedule on this gateway run on c.
func (l *RouteLoads) Clock(c *RouteClock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clock = c
}

// BeforePublish sets what runs on this gateway right before it writes the
// record of a route to the group. The gateway holds the lock of its routes
// then: a record that arrives is not put in before the write is done.
func (l *RouteLoads) BeforePublish(f func(id string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.before = f
}

// OnLoad sets what runs on this gateway while it loads routes. The gateway
// does not hold the lock of its routes then: a record that arrives is put
// in.
func (l *RouteLoads) OnLoad(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onLoad = f
}

// RealLoads makes the gateway load its routes into Caddy after all; what
// stays of the fake is FailPublish and BeforePublish.
func (l *RouteLoads) RealLoads() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.real = true
}

// Last is the set of routes of the latest load, as "id>upstream" sorted and
// joined by spaces, and how many loads there were.
func (l *RouteLoads) Last() (routes string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last, l.n
}

// Attempts is how often this gateway set out to write a route record to
// the group, failed writes included.
func (l *RouteLoads) Attempts() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.attempts
}

// FailPublish makes the next n writes of a route record to the group fail
// on this gateway.
func (l *RouteLoads) FailPublish(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failPublish = n
}

var (
	routeFakes     sync.Map // data directory -> *RouteLoads
	routeFakesOnce sync.Once
)

// FakeRouteLoads makes the gateway that runs on dataDir, now or later, note
// its routes instead of loading them into Caddy: a process runs one Caddy,
// and a test of two gateways that both set routes needs neither. Everything
// above the load (the checks, routes.json, the records of the group) runs
// as it is. The hooks stay for the process and answer only for the
// directories named here, so the test may run in parallel.
func FakeRouteLoads(dataDir string) *RouteLoads {
	l := &RouteLoads{}
	routeFakes.Store(dataDir, l)
	routeFakesOnce.Do(func() {
		load := func(dir string, all []routes.Route) (bool, error) {
			v, ok := routeFakes.Load(dir)
			if !ok {
				return false, nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			real, onLoad := l.real, l.onLoad
			l.mu.Unlock()
			if real {
				return false, nil
			}
			if onLoad != nil {
				onLoad()
			}
			out := make([]string, 0, len(all))
			for _, r := range all {
				out = append(out, r.ID+">"+strings.Join(r.Upstreams, ","))
			}
			sort.Strings(out)
			l.mu.Lock()
			l.n++
			l.last = strings.Join(out, " ")
			l.mu.Unlock()
			return true, nil
		}
		dynamic_routes.TestRouteLoad.Store(&load)
		publish := func(dir, id string, deleted bool) error {
			v, ok := routeFakes.Load(dir)
			if !ok {
				return nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			before := l.before
			l.mu.Unlock()
			if before != nil {
				before(id)
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			l.attempts++
			if l.failIDs[id] {
				return errors.New("test: the write of the record of this route fails")
			}
			if l.failPublish > 0 {
				l.failPublish--
				return errors.New("test: the write of the route record fails")
			}
			return nil
		}
		dynamic_routes.TestRoutePublish.Store(&publish)
		store := func(dir, step, id string) error {
			v, ok := routeFakes.Load(dir)
			if !ok {
				return nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			before := l.beforeStore
			l.mu.Unlock()
			if before != nil {
				before(step, id)
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.failSteps[step] > 0 {
				l.failSteps[step]--
				return errors.New("test: cluster.db takes no write (" + step + ")")
			}
			return nil
		}
		dynamic_routes.TestRouteStore.Store(&store)
		take := func(dir, id string, put bool) {
			v, ok := routeFakes.Load(dir)
			if !ok {
				return
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			onTake := l.onTake
			l.mu.Unlock()
			if onTake != nil {
				onTake(id, put)
			}
		}
		dynamic_routes.TestRouteTake.Store(&take)
		clock := func(dir string) (func() time.Time, func(time.Duration, func()) func() bool) {
			v, ok := routeFakes.Load(dir)
			if !ok {
				return nil, nil
			}
			l := v.(*RouteLoads)
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.clock == nil {
				return nil, nil
			}
			return l.clock.Now, l.clock.after
		}
		dynamic_routes.TestRouteClock.Store(&clock)
	})
	return l
}

// The routes of a gateway, as the module that runs now has them
// (feature/dynamic_routes). A gateway without it fails the call.

func (gw *Gateway) dynamicRoutes() (*dynamic_routes.DynamicRoutesService, error) {
	for _, m := range gw.modules.Load().running {
		if m, ok := m.(*dynamic_routes.DynamicRoutesService); ok {
			return m, nil
		}
	}
	return nil, errors.New("the gateway runs no module schild.dynamic_routes")
}

func (gw *Gateway) PutRoute(ctx context.Context, r routes.Route) error {
	m, err := gw.dynamicRoutes()
	if err != nil {
		return err
	}
	return m.Put(ctx, r)
}

func (gw *Gateway) DeleteRoute(ctx context.Context, id string) error {
	m, err := gw.dynamicRoutes()
	if err != nil {
		return err
	}
	return m.Delete(ctx, id)
}

func (gw *Gateway) ListRoutes() ([]routes.Route, error) {
	m, err := gw.dynamicRoutes()
	if err != nil {
		return nil, err
	}
	return m.List()
}

func (gw *Gateway) GetRoute(id string) (routes.Route, bool, error) {
	m, err := gw.dynamicRoutes()
	if err != nil {
		return routes.Route{}, false, err
	}
	return m.Get(id)
}

// RouteConflicts are the routes that are held and not loaded.
func (gw *Gateway) RouteConflicts() []dynamic_routes.RouteConflict {
	m, err := gw.dynamicRoutes()
	if err != nil {
		panic(err)
	}
	return m.RouteConflicts()
}

// SyncRoutes runs the look of the routes now.
func (gw *Gateway) SyncRoutes() {
	m, err := gw.dynamicRoutes()
	if err != nil {
		panic(err)
	}
	m.Look()
}

// The errors of a refused call.
var (
	RouteHostTaken  = dynamic_routes_contract.ErrHostTaken
	RouteNotStored  = dynamic_routes_contract.ErrNotStored
	RouteUnreadable = dynamic_routes_contract.ErrUnreadable
)

// RouteCode is which of them err is, nil for none.
func RouteCode(err error) error {
	for _, code := range []error{RouteHostTaken, RouteNotStored, RouteUnreadable} {
		if errors.Is(err, code) {
			return code
		}
	}
	return nil
}

// RoutesHeader is the line the builds 0.1.0-alpha.8 to 0.1.0-alpha.17 wrote above the
// blocks rendered. It is spelled out: such files are on the disks of operators.
func RoutesHeader(rendered string) string {
	return fmt.Sprintf("# schild-routes: sha256=%x the site blocks below are the declarative routes of this gateway. schild writes them, a change here is lost.\n", sha256.Sum256([]byte(rendered)))
}

// BeforeRouteSwap makes f run in every load of the routes of the gateway on
// dataDir, after the routes to load are decided and before the lock of the
// ingress is taken, until the function returned is called.
func BeforeRouteSwap(dataDir string, f func()) (restore func()) {
	hook := func(dir string) {
		if dir == dataDir {
			f()
		}
	}
	dynamic_routes.TestRouteSwap.Store(&hook)
	return func() { dynamic_routes.TestRouteSwap.Store(nil) }
}

// RouteHandoverPath is where a gateway keeps the list of the routes it has
// to hand over.
func RouteHandoverPath(dataDir string) string { return filepath.Join(dataDir, "routes-handover.json") }

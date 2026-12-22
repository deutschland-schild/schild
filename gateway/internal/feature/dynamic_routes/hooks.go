package dynamic_routes

import (
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/routes"
)

// What tests run inside the routes of the gateway on dataDir. A release build
// has nothing that sets them (hooks_test_only.go).

// testRouteLoad, in tests, takes the place of the load into Caddy for the
// gateways it answers for (handled): a process runs one Caddy, so two
// gateways of one test cannot both load routes.
var testRouteLoad atomic.Pointer[func(dataDir string, all []routes.Route) (handled bool, err error)]

// testRoutePublish, in tests, runs before a route record is written to the
// group; its error is the error of the write.
var testRoutePublish atomic.Pointer[func(dataDir, id string, deleted bool) error]

// testRouteStore, in tests, runs before the two other steps of a call that
// touch cluster.db: step "probe" is the look before the load whether the
// store takes a write, step "cancel" the note that a route is not handed
// over. Its error is the error of the step.
var testRouteStore atomic.Pointer[func(dataDir, step, id string) error]

// testRouteTake, in tests, runs when a record of a route another gateway
// wrote reaches this one (TakeGroupRoute): with put false before the lock of the
// routes is taken, when the record is in the store, and with put true after
// the record was put into the view.
var testRouteTake atomic.Pointer[func(dataDir, id string, put bool)]

// testRouteSwap, in tests, runs in a load of the routes after the routes to
// load are decided and before the lock of the ingress is taken.
var testRouteSwap atomic.Pointer[func(dataDir string)]

// testRouteClock, in tests, gives the clock and the timer of the loads that
// records schedule on a gateway (scheduleLoadLocked); nil for the real ones.
var testRouteClock atomic.Pointer[func(dataDir string) (now func() time.Time, after func(d time.Duration, f func()) (stop func() bool))]

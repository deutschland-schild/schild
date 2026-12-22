//go:build !release

package dynamic_routes

// The hooks for the tests of other packages, and the look without its loop.
// TEST ONLY.
var (
	TestRouteLoad    = &testRouteLoad
	TestRoutePublish = &testRoutePublish
	TestRouteStore   = &testRouteStore
	TestRouteTake    = &testRouteTake
	TestRouteSwap    = &testRouteSwap
	TestRouteClock   = &testRouteClock
)

// Look runs the look of every second now, with the load it finds due.
func (m *DynamicRoutesState) Look() {
	if m.look() {
		m.applyRoutes()
	}
}

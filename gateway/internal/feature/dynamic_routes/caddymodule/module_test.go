package caddymodule

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/impl"
)

// Two configs at the same time, as during a reload, have the same routes and the
// same locks around them. The next start after the last config reads anew.
func TestRoutesLiveAsLongAsAConfig(t *testing.T) {
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity)}
	load := func() (end func(), state *impl.DynamicRoutesState) {
		t.Helper()
		c, end := test_config.New(t, core)
		s, err := new(DynamicRoutesServiceFactory).Build(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return end, s.(*impl.DynamicRoutesService).DynamicRoutesState
	}
	endFirst, a := load()
	endSecond, b := load()
	if a != b {
		t.Error("a second config has routes of its own")
	}
	endFirst()
	endThird, c := load()
	if c != a {
		t.Error("the routes ended with the first config")
	}
	endSecond()
	endThird()
	endFourth, d := load()
	defer endFourth()
	if d == a {
		t.Error("the routes outlived the last config")
	}
}

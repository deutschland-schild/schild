package state_pool_test

import (
	"errors"
	"testing"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
)

type testState struct{ closed int }

func (s *testState) Destruct() error {
	s.closed++
	return nil
}

func newTestState() *testState { return new(testState) }

func TestStateLivesUntilTheLastConfigEnds(t *testing.T) {
	pool, gateway := state_pool.New[*testState](), new(modules.GatewayIdentity)
	before, endBefore := test_config.New(t, modules.SchildCore{Gateway: gateway})
	after, endAfter := test_config.New(t, modules.SchildCore{Gateway: gateway})
	state := pool.Take(before, newTestState)
	if pool.Take(after, newTestState) != state {
		t.Fatal("the config after a reload has a state of its own")
	}
	endBefore()
	if state.closed != 0 {
		t.Fatal("closed while a config uses it")
	}
	endAfter()
	if state.closed != 1 {
		t.Fatalf("closed %d times after the last config, want once", state.closed)
	}
	next, endNext := test_config.New(t, modules.SchildCore{Gateway: gateway})
	defer endNext()
	if pool.Take(next, newTestState) == state {
		t.Fatal("a closed state came back")
	}
}

func TestEveryGatewayHasItsOwnState(t *testing.T) {
	pool := state_pool.New[*testState]()
	one, endOne := test_config.New(t, modules.SchildCore{Gateway: new(modules.GatewayIdentity)})
	two, endTwo := test_config.New(t, modules.SchildCore{Gateway: new(modules.GatewayIdentity)})
	defer endTwo()
	a, b := pool.Take(one, newTestState), pool.Take(two, newTestState)
	if a == b {
		t.Fatal("two gateways share a state")
	}
	endOne()
	if a.closed != 1 || b.closed != 0 {
		t.Fatalf("closed %d and %d times, want 1 and 0", a.closed, b.closed)
	}
}

func TestNothingStaysAfterAnError(t *testing.T) {
	pool, gateway := state_pool.New[*testState](), new(modules.GatewayIdentity)
	refused, endRefused := test_config.New(t, modules.SchildCore{Gateway: gateway})
	broken := errors.New("broken")
	if _, err := pool.TakeOrLoad(refused, func() (*testState, error) { return nil, broken }); !errors.Is(err, broken) {
		t.Fatalf("error %v, want that of load", err)
	}
	endRefused()
	next, endNext := test_config.New(t, modules.SchildCore{Gateway: gateway})
	defer endNext()
	if pool.Take(next, newTestState) == nil {
		t.Fatal("no state after an error")
	}
}

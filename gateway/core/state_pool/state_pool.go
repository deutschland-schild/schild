// Package state_pool keeps what a module must not lose in a reload, such as the count of
// wrong passwords.
//
// A reload builds the services of the new config while those of the old one still run.
// Both take the same state from the pool of their module:
//
//	config 1:  Take ---- uses the state ---- end
//	config 2:              Take ---- uses the state ---- end
//	                                                      the state is closed
//
// A module only takes. The core gives the state back when the config ends or is refused.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package state_pool

import (
	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
)

// StatePool holds one State for each running gateway. A module has it in a package
// variable, because nothing else of a module outlives its config. Destruct of the State
// runs when the last config that took it has ended.
type StatePool[State caddy.Destructor] struct {
	states *caddy.UsagePool // by SchildCore.Gateway
}

func New[State caddy.Destructor]() *StatePool[State] {
	return &StatePool[State]{states: caddy.NewUsagePool()}
}

// Take returns the state of the gateway, and creates it for its first config.
func (p *StatePool[State]) Take(c modules.SchildCore, create func() State) State {
	state, _ := p.TakeOrLoad(c, func() (State, error) { return create(), nil })
	return state
}

// TakeOrLoad is Take for a state that can fail to be made, such as an open database.
// After an error nothing stays in the pool.
func (p *StatePool[State]) TakeOrLoad(c modules.SchildCore, load func() (State, error)) (State, error) {
	if c.Gateway == nil {
		panic("state_pool: SchildCore.Gateway is nil, so all gateways would share one state")
	}
	state, _, err := p.states.LoadOrNew(c.Gateway, func() (caddy.Destructor, error) { return load() })
	if err != nil {
		var none State
		return none, err
	}
	c.AtConfigEnd(func() error {
		_, err := p.states.Delete(c.Gateway)
		return err
	})
	return state.(State), nil
}

// References is the number of configs that hold the state of a gateway, for tests.
func (p *StatePool[State]) References(gateway *modules.GatewayIdentity) int {
	n, _ := p.states.References(gateway)
	return n
}

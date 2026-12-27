package internal

import (
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/core/modules"
)

// ownStatesOfWebsites are the states that the websites of the config that runs set
// themselves. Every matched rule of a request asks for them, so they are read once for
// each set of websites.
type ownStatesOfWebsites struct {
	running func() *modules.WebsitesOfConfig
	last    atomic.Pointer[ownStatesOfConfig]
}

type ownStatesOfConfig struct {
	of     *modules.WebsitesOfConfig
	states map[string]rules.WebsiteEnforcementModes
}

// OfRunningWebsites are the states by the id of the website. Nobody changes the map.
func (o *ownStatesOfWebsites) OfRunningWebsites() map[string]rules.WebsiteEnforcementModes {
	running := o.running()
	if last := o.last.Load(); last != nil && last.of == running {
		return last.states
	}
	states, _ := ownStatesIn(running.SchildBlocks) // CheckCaddyConfig has refused what is an error
	next := &ownStatesOfConfig{of: running, states: states}
	o.last.Store(next)
	return next.states
}

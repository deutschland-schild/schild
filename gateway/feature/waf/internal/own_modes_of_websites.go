package internal

import (
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/core/modules"
)

// ownModesOfWebsites are the modes that the websites of the config that runs set
// themselves. Every matched rule of a request asks for them, so they are read once for
// each set of websites.
type ownModesOfWebsites struct {
	running func() *modules.WebsitesOfConfig
	last    atomic.Pointer[ownModesOfConfig]
}

type ownModesOfConfig struct {
	of    *modules.WebsitesOfConfig
	modes map[string]rules.WebsiteEnforcementModes
}

// OfRunningWebsites are the modes by the id of the website. Nobody changes the map.
func (o *ownModesOfWebsites) OfRunningWebsites() map[string]rules.WebsiteEnforcementModes {
	running := o.running()
	if last := o.last.Load(); last != nil && last.of == running {
		return last.modes
	}
	modes, _ := ownModesIn(running.SchildBlocks) // CheckCaddyConfig has refused what is an error
	next := &ownModesOfConfig{of: running, modes: modes}
	o.last.Store(next)
	return next.modes
}

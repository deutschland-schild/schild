package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// What the gateway does for the module schild.behaviour, and without it.

// behaviourInForce are the settings the module applies, nil without it.
func (gw *Gateway) behaviourInForce() *behaviour.SettingsInForce {
	set := gw.modules.Load()
	if set == nil || set.behaviour == nil {
		return nil
	}
	s := set.behaviour.Settings()
	return &s
}

// Package test_config plays one config of a gateway for the test of a module, without Caddy.
package test_config

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Load takes a service from Build through Connect and Load, as the core does, with others as
// the only other modules.
func Load(t testing.TB, service modules.SchildService, others ...modules.SchildService) error {
	t.Helper()
	if s, ok := service.(modules.ConnectsToOthers); ok {
		if err := s.Connect(append(modules.BuiltModules{service}, others...)); err != nil {
			return err
		}
	}
	if s, ok := service.(modules.LoadsStoredState); ok {
		return s.Load(t.Context())
	}
	return nil
}

// New returns what a module gets for a config of the gateway in core. end does what
// happens when Caddy ends or refuses the config. Two calls with the same core are the
// configs before and after a reload.
func New(t testing.TB, core modules.SchildCore) (config modules.SchildCore, end func()) {
	var atConfigEnd []func() error
	core.AtConfigEnd = func(f func() error) { atConfigEnd = append(atConfigEnd, f) }
	return core, func() {
		t.Helper()
		for _, f := range atConfigEnd {
			if err := f(); err != nil {
				t.Error(err)
			}
		}
	}
}

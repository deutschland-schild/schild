// Package test_config plays one config of a gateway for the test of a module, without Caddy.
package test_config

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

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

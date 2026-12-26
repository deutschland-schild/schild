// Package allowlisttest is what the tests of others need of the own addresses
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package allowlisttest

import (
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/impl"
)

// AllowlistService is the service of the module.
type AllowlistService = impl.AllowlistService

// NewAllowlistService answers from state.
func NewAllowlistService(settings config.AllowlistConfig, core modules.SchildCore, state *AllowlistState) *AllowlistService {
	return impl.NewAllowlistService(settings, core, state)
}

// AllowlistState holds the entries in force, and outlives a reload.
type AllowlistState = impl.AllowlistState

// NewAllowlistState has no entry yet.
func NewAllowlistState() *AllowlistState {
	return impl.NewAllowlistState()
}

// Package humanchecktest is what the tests of others need of the browser check
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package humanchecktest

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/impl"
)

// HumanCheckService is the service of the module.
type HumanCheckService = impl.HumanCheckService

// NewHumanCheckService answers from state.
func NewHumanCheckService(core modules.SchildCore, state *HumanCheckState) *HumanCheckService {
	return impl.NewHumanCheckService(core, state)
}

// HumanCheckState holds the policies and keys in force, and outlives a reload.
type HumanCheckState = impl.HumanCheckState

// NewHumanCheckState has keys of its own and no policy yet.
func NewHumanCheckState() *HumanCheckState {
	return impl.NewHumanCheckState()
}

// PersistentHumanCheckState is what schild.db holds: the keys and the policies by website id.
type PersistentHumanCheckState = impl.PersistentHumanCheckState

// NewPersistentHumanCheckState has new keys and no policy.
func NewPersistentHumanCheckState(now time.Time) *PersistentHumanCheckState {
	return impl.NewPersistentHumanCheckState(now)
}

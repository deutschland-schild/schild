// Package humanchecktest is what the tests of others need of the browser check
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package humanchecktest

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/internal"
)

// HumanCheckService is the service of the module.
type HumanCheckService = internal.HumanCheckService

// NewHumanCheckService answers from state.
func NewHumanCheckService(core modules.SchildCore, state *HumanCheckState) *HumanCheckService {
	return internal.NewHumanCheckService(core, state)
}

// HumanCheckState holds the policies and keys in force, and outlives a reload.
type HumanCheckState = internal.HumanCheckState

// NewHumanCheckState has keys of its own and no policy yet.
func NewHumanCheckState() *HumanCheckState {
	return internal.NewHumanCheckState()
}

// PersistentHumanCheckState is what schild.db holds: the keys and the policies by website id.
type PersistentHumanCheckState = internal.PersistentHumanCheckState

// NewPersistentHumanCheckState has new keys and no policy.
func NewPersistentHumanCheckState(now time.Time) *PersistentHumanCheckState {
	return internal.NewPersistentHumanCheckState(now)
}

// StoredHumanCheckPolicy is the policy of one website, and who set it.
type StoredHumanCheckPolicy = internal.StoredHumanCheckPolicy

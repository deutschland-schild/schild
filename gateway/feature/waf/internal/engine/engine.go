// Package engine compiles the rules of all repositories (ADR-0004) with Coraza, and says
// which of them match a request. Which rules go in decides package registry.
//
// Coraza runs in DetectionOnly mode: it evaluates and records every rule and blocks
// nothing. contract/rules decides afterwards what a match does, by repository and mode.
// The score of the CRS is computed here again from rules of the CRS only, so that no
// other rule can lift it over its threshold.
//
// An Instance never changes. Other rules are a new one, which the Engine takes in place
// of the old; a request keeps the one it began with, so none is dropped (B07).
package engine

import (
	"sync/atomic"
)

// Engine holds the Instance that runs. Swapping it needs no lock on the way of a request.
type Engine struct{ current atomic.Pointer[Instance] }

// Current returns the active instance (never nil after the first Swap).
func (e *Engine) Current() *Instance { return e.current.Load() }

// Swap activates inst atomically and returns the previous one. The previous
// instance is closed: since Coraza 3.5 compiled patterns live in a global
// memoize cache with one owner per WAF, and without Close every rule swap
// would keep its owner entries forever. Transactions in flight keep working
// (they hold their own references to the compiled rules).
func (e *Engine) Swap(inst *Instance) *Instance {
	old := e.current.Swap(inst)
	if old != nil && old != inst {
		old.Close()
	}
	return old
}

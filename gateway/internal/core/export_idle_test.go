//go:build !release

package core

import (
	"time"

	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

// SetSharedSafety sets after how long the loop of the shared things works
// although nothing changed, and returns how to undo it.
func SetSharedSafety(d time.Duration) (undo func()) {
	undoShared, old := clusterimpl.SetSharedSafety(d), ruleRetryAfter
	ruleRetryAfter = d
	return func() {
		undoShared()
		ruleRetryAfter = old
	}
}

// SharedRuleRetry reports whether the last activation failed and optionally
// advances only this node's retry deadline.
func (gw *Gateway) SharedRuleRetry(advance bool) (pending bool) {
	gw.State().BetweenRounds(func() {
		pending = !gw.ruleRetry.IsZero()
		if pending && advance {
			gw.ruleRetry = time.Now()
		}
	})
	return pending
}

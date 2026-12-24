//go:build !release

package core

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	wafimpl "github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
)

// SetSharedSafety sets after how long the loop of the shared things works
// although nothing changed, and returns how to undo it.
func SetSharedSafety(d time.Duration) (undo func()) {
	return clusterimpl.SetSharedSafety(d)
}

// SharedRuleRetry reports whether the last activation failed and optionally
// advances only this node's retry deadline.
func (gw *Gateway) SharedRuleRetry(advance bool) (pending bool) {
	m, err := modules.FindRequired[*wafimpl.WAFService](gw.RunningModules())
	return err == nil && m.RulesOfGroup().RetryPending(advance)
}

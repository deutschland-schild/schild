//go:build !release

package app

import (
	"context"
	"time"
)

// SharedRounds counts the rounds of the loop of the shared things that
// worked (cluster_state.go syncShared).
func (s *ClusterState) SharedRounds() int64 { return s.sharedRounds.Load() }

// StateHashesComputed counts how often the fingerprint of the state was
// computed anew (cluster_fingerprint.go stateHashes).
func (s *ClusterState) StateHashesComputed() int64 { return s.stateWatch.computed.Load() }

// MetricsAnswerHits counts the answers to members' questions for metric
// buckets that were given from what was kept.
func (s *ClusterState) MetricsAnswerHits() int64 {
	if s.groupMetrics == nil {
		return 0
	}
	return s.groupMetrics.answerHits.Load()
}

// SetSharedSafety sets after how long the loop of the shared things works
// although nothing changed, and returns how to undo it.
func SetSharedSafety(d time.Duration) (undo func()) {
	old, oldRetry := sharedSafety, ruleRetryAfter
	sharedSafety, ruleRetryAfter = d, d
	return func() { sharedSafety, ruleRetryAfter = old, oldRetry }
}

// StateHashes are the hashes of this node's state right now.
func (s *ClusterState) StateHashes() map[string]string {
	return s.stateHashes(context.Background(), time.Now())
}

// SharedRuleRetry reports whether the last activation failed and optionally
// advances only this node's retry deadline.
func (a *App) SharedRuleRetry(advance bool) bool {
	a.clusterState.sharedMu.Lock()
	defer a.clusterState.sharedMu.Unlock()
	pending := !a.ruleRetry.IsZero()
	if pending && advance {
		a.ruleRetry = time.Now()
	}
	return pending
}

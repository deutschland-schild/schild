//go:build !release

package internal

import (
	"time"
)

// What the tests of a group look at and move on. A release build has none of it.

// RulesOfGroup builds the rules with what the group sent.
func (s *WAFState) RulesOfGroup() *RulesOfGroup { return s.rulesOfGroup }

// RetryPending reports whether the last build of the rules of the group failed. advance
// makes its retry due now.
func (r *RulesOfGroup) RetryPending(advance bool) (pending bool) {
	r.lock.Lock()
	defer r.lock.Unlock()
	pending = !r.retryAt.IsZero()
	if pending && advance {
		r.retryAt = time.Now()
	}
	return pending
}

package store

import (
	"context"
	"testing"
)

// What the tests of store_test need of the inside. They lie outside the package, because they
// write events with stored_events, which imports it.

const AgentCallsMax = agentCallsMax

func PageBytes(ctx context.Context, s *Store) int64 { return s.pageBytes(ctx) }

func BaselineDB(t *testing.T, legacy bool) string { return baselineDB(t, legacy) }

// OnOutboxCommitted has f run between the commit of a note and its place in memory.
func OnOutboxCommitted(f func(*Store)) { outboxCommitted = f }

// OutboxFree reports whether nobody holds the lock of the outbox.
func OutboxFree(s *Store) bool {
	if !s.outbox.wmu.TryLock() {
		return false
	}
	s.outbox.wmu.Unlock()
	return true
}

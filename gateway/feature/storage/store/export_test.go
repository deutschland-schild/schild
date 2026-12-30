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

// User, CreateFirstUser and HasUsers are the rows of a feature for the tests of the upgrade. The
// queries of the dashboard lie in dashboard/internal/stored_accounts, which imports store.
type User struct{ Name, Hash, Role string }

func (s *Store) CreateFirstUser(ctx context.Context, u User) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO users(name, hash, role, created_ms) VALUES(?, ?, ?, 0)", u.Name, u.Hash, u.Role)
	return err
}

func (s *Store) HasUsers(ctx context.Context) bool {
	var n int
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n > 0
}

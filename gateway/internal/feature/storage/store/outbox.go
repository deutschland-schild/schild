package store

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// The lifts a node of a group still owes its group (contracts/cluster.md,
// class lifts; ADR-0010). A lift is noted here in the transaction of the change
// that made it, and the node writes it to the group from here until that
// succeeds, also after a restart. A row holds the incident number and the
// time, no address.
//
// Migration 2 also marks who decided a kept block (kept_blocks.own): 1 this
// gateway, 0 another node of its group (the block was taken from the
// group). A node writes only its own decisions to its group. A row a build
// before the mark kept does not say (-1) and counts as this gateway's own.

const outboxMigration = `
CREATE TABLE cluster_outbox (
  incident TEXT PRIMARY KEY,
  at_ms INTEGER NOT NULL
);
ALTER TABLE kept_blocks ADD COLUMN own INTEGER NOT NULL DEFAULT -1;
`

// Lift is one lift that waits for the group.
type Lift struct {
	Incident string
	At       time.Time
}

// outbox is the state of the lifts in memory: whether this gateway notes
// any (a single gateway has no group to tell and notes none), and which
// incidents wait, so the node asks without a look into the database.
//
// Two locks, and one order. wmu is taken by whoever changes the table
// cluster_outbox, before its transaction begins and until the change is in
// memory: the paths that note a lift, the removal of a written one, the
// first read. The database opens a write transaction with the write lock
// (_txlock=immediate), so the order is always wmu, then the database, then
// mu; nobody holds the database's write lock and waits for wmu. mu guards
// the map alone and is never held across a statement, so LiftNoted and
// LiftsWaiting, which the request path and the round call, never wait
// behind the database. Nothing here takes a lock of another package.
type outbox struct {
	on  atomic.Bool
	wmu sync.Mutex
	mu  sync.Mutex
	// noted, under mu: the incidents whose lift waits.
	noted map[string]struct{}
	// loaded, under mu: noted holds what waited before the start too.
	loaded bool
}

// ShareLifts makes the store note lifts from now on: the gateway is a node
// of a group. It cannot fail, so no lift of a node is lost because this
// call was. What waited before the start is read with it, and when that
// read fails, again with every later look of the round until it succeeds
// (WaitingLifts).
func (s *Store) ShareLifts() {
	s.outbox.on.Store(true)
	_ = s.loadLifts(context.Background())
}

// loadLifts reads the lifts that waited before the start, once.
func (s *Store) loadLifts(ctx context.Context) error {
	s.outbox.wmu.Lock()
	defer s.outbox.wmu.Unlock()
	s.outbox.mu.Lock()
	loaded := s.outbox.loaded
	s.outbox.mu.Unlock()
	if loaded {
		return nil
	}
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT incident FROM cluster_outbox`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.outbox.mu.Lock()
	s.remember(ids)
	s.outbox.loaded = true
	s.outbox.mu.Unlock()
	return nil
}

// remember puts incidents into noted. Called with mu held.
func (s *Store) remember(incidents []string) {
	if s.outbox.noted == nil {
		s.outbox.noted = map[string]struct{}{}
	}
	for _, id := range incidents {
		s.outbox.noted[id] = struct{}{}
	}
}

// LiftsWaiting reports whether a lift waits for the group, without a look
// into the database. Until the lifts from before the start are read it says
// yes: the look that follows reads them.
func (s *Store) LiftsWaiting() bool {
	if !s.outbox.on.Load() {
		return false
	}
	s.outbox.mu.Lock()
	defer s.outbox.mu.Unlock()
	return !s.outbox.loaded || len(s.outbox.noted) > 0
}

// LiftNoted reports whether the lift of an incident waits for the group. It
// reads memory alone and waits for no statement: the request path asks when
// a new block draws its number.
func (s *Store) LiftNoted(incident string) bool {
	if !s.outbox.on.Load() {
		return false
	}
	s.outbox.mu.Lock()
	defer s.outbox.mu.Unlock()
	_, ok := s.outbox.noted[incident]
	return ok
}

// SharesLifts reports whether this gateway is a node of a group, which has to hear of a lift.
func (s *Store) SharesLifts() bool { return s.outbox.on.Load() }

// outboxCommitted, in tests, runs after a transaction that notes lifts is
// committed and before the lifts are in memory.
var outboxCommitted func(s *Store)

// NoteLiftsForGroup notes the lift of each incident for the group, in the transaction of ctx. A
// single gateway notes nothing. Who lifts a block calls stored_events.LiftIncidents, which
// changes the incidents too.
//
// InTx holds outbox.wmu from before the transaction until the lifts are in memory, so this is
// one step for LiftWritten: a lift that is written to the group and removed right after
// the commit would otherwise stay in memory, and the node would look into
// the database for it with every round until its restart.
func (s *Store) NoteLiftsForGroup(ctx context.Context, at time.Time, incidents ...string) error {
	if !s.SharesLifts() {
		return nil
	}
	return s.InTx(ctx, func(ctx context.Context) error {
		var noted []string
		for _, incident := range incidents {
			if incident == "" {
				continue
			}
			if _, err := s.q(ctx).ExecContext(ctx, `INSERT OR IGNORE INTO cluster_outbox(incident, at_ms) VALUES(?, ?)`, incident, Millis(at)); err != nil {
				return err
			}
			noted = append(noted, incident)
		}
		AfterCommit(ctx, func() {
			if outboxCommitted != nil {
				outboxCommitted(s)
			}
			s.outbox.mu.Lock()
			s.remember(noted)
			s.outbox.mu.Unlock()
		})
		return nil
	})
}

// WaitingLifts returns the lifts that wait, oldest first, at most limit.
func (s *Store) WaitingLifts(ctx context.Context, limit int) ([]Lift, error) {
	if err := s.loadLifts(ctx); err != nil {
		return nil, err
	}
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT incident, at_ms FROM cluster_outbox ORDER BY at_ms, incident LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Lift
	for rows.Next() {
		var l Lift
		var at int64
		if err := rows.Scan(&l.Incident, &at); err != nil {
			return nil, err
		}
		l.At = time.UnixMilli(at).UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// LiftWritten removes a lift the group holds now, or one that can never be
// written.
func (s *Store) LiftWritten(ctx context.Context, incident string) error {
	s.outbox.wmu.Lock()
	defer s.outbox.wmu.Unlock()
	if _, err := s.q(ctx).ExecContext(ctx, `DELETE FROM cluster_outbox WHERE incident = ?`, incident); err != nil {
		return err
	}
	s.outbox.mu.Lock()
	delete(s.outbox.noted, incident)
	s.outbox.mu.Unlock()
	return nil
}

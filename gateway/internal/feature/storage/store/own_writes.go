package store

import "context"

// A group of gateways pulls events and incidents from a member only when
// the member wrote some of its own (ADR-0010). OwnGen is the sign for it: a
// number that grows with every write of an event or an incident that did
// not come from another node. It says that something changed, not what; it
// starts at 0 with every start.

type foreignKey struct{}

// Foreign marks ctx for writes of rows another node of the group wrote:
// they do not count in OwnGen, or every node would ask every other again
// for what it just took from one of them.
func Foreign(ctx context.Context) context.Context {
	return context.WithValue(ctx, foreignKey{}, true)
}

// NoteWritten is told after each write of events or incidents, inside its transaction when there
// is one. bytes is what the write cost, as an estimate, for the size cap of schild.db.
func (s *Store) NoteWritten(ctx context.Context, bytes int64) {
	AfterCommit(ctx, func() {
		s.written.Add(bytes)
		if ctx.Value(foreignKey{}) == nil {
			s.ownGen.Add(1)
		}
	})
}

// OwnGen returns the number described above.
func (s *Store) OwnGen() int64 { return s.ownGen.Load() }

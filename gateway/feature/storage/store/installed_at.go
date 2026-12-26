package store

import (
	"context"
	"time"
)

// installedAtKey is per node and never shared (contract/cluster, PerNodeSettings).
const installedAtKey = "installed_at_v1"

// InstalledAt is the first start of this data directory, zero when unknown. The learning time
// of the behaviour begins with it (FEAT-06), and it tells the event stores of a gateway apart
// that was installed twice (contracts/cluster.md).
func (s *Store) InstalledAt(ctx context.Context) time.Time {
	raw, err := s.Get(ctx, installedAtKey)
	if err != nil {
		return time.Time{}
	}
	at, _ := time.Parse(time.RFC3339, string(raw))
	return at
}

// NoteFirstStart notes at as the first start, unless one is noted. After a read error it
// notes nothing: the learning time would begin again.
func (s *Store) NoteFirstStart(ctx context.Context, at time.Time) error {
	raw, err := s.GetOrNil(ctx, installedAtKey)
	if err != nil {
		return err
	}
	if noted, err := time.Parse(time.RFC3339, string(raw)); err == nil && !noted.IsZero() {
		return nil
	}
	return s.SetInstalledAt(ctx, at)
}

func (s *Store) SetInstalledAt(ctx context.Context, at time.Time) error {
	return s.Put(ctx, installedAtKey, []byte(at.UTC().Format(time.RFC3339)))
}

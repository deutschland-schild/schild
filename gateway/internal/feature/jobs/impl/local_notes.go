package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// localNotesKey holds the notes of the jobs of a single gateway in
// schild.db. A node of a group keeps them in records of the group instead
// (cluster.ProvidesJobsOfGroup); this key is per node and is not shared.
const localNotesKey = "jobs_local_v1"

// localNotesUnreadableKey holds the last value of localNotesKey that could
// not be decoded, for whoever looks into what happened to it.
const localNotesUnreadableKey = "jobs_local_v1_unreadable"

// localNotes is the cluster.JobNotes of a single gateway: one small value in
// schild.db, read and written whole.
type localNotes struct {
	// dependencies
	store *store.Store // from the Connect of the first config
	log   *slog.Logger

	// lock serialises the notes of all jobs: they share one value, and
	// two jobs that write at once must not lose each other's note.
	lock sync.Mutex
}

type localNote struct {
	At      time.Time `json:"at"`
	Expires time.Time `json:"expires,omitzero"`
}

// load reads the notes. A store that cannot be read is an error: the caller
// must not write over notes it did not see. A value that is no object of
// notes is different, it stays unreadable however often it is read: load
// keeps a copy of it under localNotesUnreadableKey and starts with no notes,
// so the jobs run on and the next Put writes a value that can be read.
func (l *localNotes) load() (map[string]localNote, error) {
	ctx := context.Background()
	raw, err := l.store.Get(ctx, localNotesKey)
	if errors.Is(err, store.ErrNotFound) {
		return map[string]localNote{}, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]localNote
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		if err == nil {
			err = errors.New("not an object")
		}
		if perr := l.store.Put(ctx, localNotesUnreadableKey, raw); perr != nil {
			return nil, fmt.Errorf("keep unreadable job notes: %w", perr)
		}
		ratelog.Error(l.log, "local job notes are unreadable: a copy is kept and the tasks start without notes",
			"err", err, "copy", localNotesUnreadableKey)
		return map[string]localNote{}, nil
	}
	return m, nil
}

func (l *localNotes) Get(id string) (time.Time, bool) {
	l.lock.Lock()
	defer l.lock.Unlock()
	m, err := l.load()
	if err != nil {
		ratelog.Error(l.log, "read local job notes", "err", err)
		return time.Time{}, false
	}
	n, ok := m[id]
	return n.At, ok
}

func (l *localNotes) Put(id string, at, expires time.Time) error {
	l.lock.Lock()
	defer l.lock.Unlock()
	m, err := l.load()
	if err != nil {
		return err
	}
	now := time.Now()
	for k, n := range m {
		if !n.Expires.IsZero() && n.Expires.Before(now) {
			delete(m, k)
		}
	}
	m[id] = localNote{At: at.UTC(), Expires: expires}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return l.store.Put(context.Background(), localNotesKey, raw)
}

var _ cluster.JobNotes = (*localNotes)(nil)

package impl

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/stored_blocks"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// keptBlocks writes the blocks over 24 h to schild.db, which are restored at the
// start (FEAT-05 amendment, 2026-10-29). The engine never waits for the disk: it
// only queues. One write runs at a time, in the order of the queue, whoever does
// it: a put that overtakes the delete of the same client would bring a released
// block back after a restart. During a reload the loops of two configs write.
type keptBlocks struct {
	// dependencies
	store *store.Store // from BehaviourService.Load on
	log   *slog.Logger

	// instantiated
	ops chan blockOp
	// wake tells a loop that ops has something.
	wake chan struct{}

	// state
	// loops counts those that run. Without one, before the first config starts
	// and after the last one stopped, queue writes itself.
	loops   atomic.Int32
	writing sync.Mutex
}

type blockOp struct {
	put *events.ActiveBlock
	// taken: the block of put is one this node took from its group.
	taken bool
	del   string
	// ended: the incident of a block the operator ended early is stored
	// as unblocked at endedAt. foreign: another node wrote the incident,
	// so the change is no news of this node (store.Foreign).
	ended   decisions.Incident
	endedAt time.Time
	foreign bool
}

func newKeptBlocks(log *slog.Logger) *keptBlocks {
	return &keptBlocks{log: log, ops: make(chan blockOp, 4096), wake: make(chan struct{}, 1)}
}

// from has the engine queue what it keeps.
func (k *keptBlocks) from(sink *behaviour_engine.Sink) {
	sink.Persist = func(ab events.ActiveBlock) { k.queue(blockOp{put: &ab}) }
	sink.PersistTaken = func(ab events.ActiveBlock) { k.queue(blockOp{put: &ab, taken: true}) }
	sink.Unpersist = func(client string) { k.queue(blockOp{del: client}) }
	sink.Ended = func(incident decisions.Incident, at time.Time) { k.queue(blockOp{ended: incident, endedAt: at}) }
}

// run is the loop of a config. It returns when all that is queued is written: a
// block that was decided just before the stop stays kept.
func (k *keptBlocks) run(ctx context.Context) {
	k.loops.Add(1)
	defer k.flush()
	defer k.loops.Add(-1)
	for {
		k.flush()
		select {
		case <-ctx.Done():
			return
		case <-k.wake:
		}
	}
}

// flush writes all that is queued, and waits for a write that runs.
func (k *keptBlocks) flush() {
	k.writing.Lock()
	defer k.writing.Unlock()
	for {
		select {
		case op := <-k.ops:
			k.write(op)
		default:
			return
		}
	}
}

func (k *keptBlocks) write(op blockOp) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if op.foreign {
		ctx = store.Foreign(ctx)
	}
	stored := stored_blocks.NewStoredBlocks(k.store)
	var err error
	switch {
	case !op.ended.IsZero():
		if err = stored_events.MarkUnblocked(ctx, k.store, op.ended, op.endedAt, ""); errors.Is(err, store.ErrNotFound) {
			err = nil // already unblocked, deleted or never stored
		}
	case op.put != nil && op.taken:
		err = stored.PutTaken(ctx, *op.put)
	case op.put != nil:
		err = stored.Put(ctx, *op.put)
	default:
		err = stored.Delete(ctx, op.del)
	}
	if err != nil {
		ratelog.Error(k.log, "kept behaviour block not written", "err", err)
	}
}

func (k *keptBlocks) queue(op blockOp) {
	select {
	case k.ops <- op:
	default:
		if !op.ended.IsZero() {
			ratelog.Warn(k.log, "kept behaviour block queue full: the incident of a block that ended is not stored as unblocked (the block is ended; the incident keeps reading blocked on this node)")
			return
		}
		ratelog.Warn(k.log, "kept behaviour block queue full, write skipped (the block still runs in memory)")
	}
	if k.loops.Load() == 0 {
		k.flush()
		return
	}
	select {
	case k.wake <- struct{}{}:
	default: // it is told already
	}
}

// restoreBlocks reloads the kept blocks when the gateway starts; ended and
// allowlisted ones are deleted. It asks the modules schild.geo and
// schild.allowlist.
func (m *BehaviourService) restoreBlocks(ctx context.Context) {
	stored := stored_blocks.NewStoredBlocks(m.store)
	rows, err := stored.List(ctx)
	if err != nil {
		m.core.Log.Error("kept behaviour blocks not loaded", "err", err)
		return
	}
	now := time.Now()
	// The net class of a row sets its ladder (7 days only for hosting); it
	// is not trusted as stored but derived again from the geo data. A row
	// whose class no longer matches is dropped (FEAT-04 fix round 2,
	// re-measurement C: a residential address stored as hosting came back).
	keep := rows[:0:0]
	var drop []string
	for _, r := range rows {
		ip, err := netip.ParseAddr(r.ClientKey)
		if err != nil || m.geo.Lookup(ip).NetClass != r.NetClass {
			drop = append(drop, r.ClientKey)
			continue
		}
		keep = append(keep, r)
	}
	n, more := m.Engine.RestoreBlocks(keep, m.ownAt(now))
	drop = append(drop, more...)
	// Which of them another node decided: a node of a group writes only its
	// own decisions to its group. A row that does not say (a build before
	// the mark kept it) is this gateway's own. When the marks cannot be
	// read, no kept block counts as its own.
	taken, err := stored.Taken(ctx)
	if err != nil {
		m.core.Log.Error("kept behaviour blocks: the marks of own decisions are not read; no kept block is handed to a group as this node's own", "err", err)
		taken = taken[:0]
		for _, r := range keep {
			taken = append(taken, r.ClientKey)
		}
	}
	m.Engine.TakenBlocks(taken)
	if d := len(rows) - len(keep); d > 0 {
		m.core.Log.Info("kept behaviour blocks dropped: net class does not match the geo data", "blocks", d)
	}
	for _, k := range drop {
		_ = stored.Delete(ctx, k)
	}
	if n > 0 {
		m.core.Log.Info("kept behaviour blocks restored", "blocks", n)
	}
}

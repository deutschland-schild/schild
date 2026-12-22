package app

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// FEAT-05 amendment (2026-10-29): behaviour blocks over 24 h are kept in
// schild.db and restored at start. One writer goroutine keeps the order of
// puts and deletes; the engine never waits for the disk.

type blockOp struct {
	put *events.ActiveBlock
	// taken: the block of put is one this node took from its group.
	taken bool
	del   string
	flush chan struct{}
	// ended: the incident of a block the operator ended early is stored
	// as unblocked at endedAt. foreign: another node wrote the incident,
	// so the change is no news of this node (store.Foreign).
	ended   string
	endedAt time.Time
	foreign bool
}

// startBlockWriter starts the writer of kept behaviour blocks. ctx is the
// life of the app (the one app.New got): when it ends, the writer returns, so
// the App and its engines are no longer pinned by the writer goroutine (a
// test harness that runs a dozen apps in one process otherwise keeps every
// App alive, and the container's held memory meets the memory pressure brake
// of ADR-0003).
func (a *App) startBlockWriter(ctx context.Context) {
	a.blockOps = make(chan blockOp, 4096)
	a.blockWriterDone = make(chan struct{})
	go func() {
		defer close(a.blockWriterDone)
		for {
			select {
			case <-ctx.Done():
				// Write what is already queued before the writer ends: a
				// block that was decided just before the stop stays kept.
				for {
					select {
					case op := <-a.blockOps:
						a.writeBlockOp(op)
					default:
						return
					}
				}
			case op := <-a.blockOps:
				a.writeBlockOp(op)
			}
		}
	}()
	a.Behaviour.Sink.Persist = func(ab events.ActiveBlock) { a.queueBlockOp(blockOp{put: &ab}) }
	a.Behaviour.Sink.PersistTaken = func(ab events.ActiveBlock) { a.queueBlockOp(blockOp{put: &ab, taken: true}) }
	a.Behaviour.Sink.Unpersist = func(k string) { a.queueBlockOp(blockOp{del: k}) }
	a.Behaviour.Sink.Ended = func(incident string, at time.Time) { a.queueBlockOp(blockOp{ended: incident, endedAt: at}) }
}

// writeBlockOp runs one queued kept-block write (or answers a flush).
func (a *App) writeBlockOp(op blockOp) {
	if op.flush != nil {
		close(op.flush)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if op.foreign {
		ctx = store.Foreign(ctx)
	}
	var err error
	switch {
	case op.ended != "":
		if err = a.Store.MarkUnblocked(ctx, op.ended, op.endedAt, ""); errors.Is(err, store.ErrNotFound) {
			err = nil // already unblocked, deleted or never stored
		}
	case op.put != nil && op.taken:
		err = a.Store.PutTakenBlock(ctx, *op.put)
	case op.put != nil:
		err = a.Store.PutBlock(ctx, *op.put)
	default:
		err = a.Store.DeleteBlock(ctx, op.del)
	}
	cancel()
	if err != nil {
		ratelog.Error(a.log, "kept behaviour block not written", "err", err)
	}
}

func (a *App) queueBlockOp(op blockOp) {
	select {
	case a.blockOps <- op:
	default:
		if op.ended != "" {
			ratelog.Warn(a.log, "kept behaviour block queue full: the incident of a block that ended is not stored as unblocked (the block is ended; the incident keeps reading blocked on this node)")
			return
		}
		ratelog.Warn(a.log, "kept behaviour block queue full, write skipped (the block still runs in memory)")
	}
}

// FlushBlocks waits until every queued kept-block write is done (tests,
// shutdown). The writer returns when the app's context ends; a flush after
// that returns at once (there is nobody left to wait for).
func (a *App) FlushBlocks() {
	if a.blockOps == nil {
		return
	}
	done := make(chan struct{})
	select {
	case a.blockOps <- blockOp{flush: done}:
	case <-a.blockWriterDone:
		return
	}
	select {
	case <-done:
	case <-a.blockWriterDone:
	}
}

// restoreBlocks reloads the kept blocks at start; ended and allowlisted
// ones are deleted.
func (a *App) restoreBlocks(ctx context.Context) {
	rows, err := a.Store.ListBlocks(ctx)
	if err != nil {
		a.log.Error("kept behaviour blocks not loaded", "err", err)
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
		if err != nil || a.Geo == nil || a.Geo.Lookup(ip).NetClass != r.NetClass {
			drop = append(drop, r.ClientKey)
			continue
		}
		keep = append(keep, r)
	}
	n, more := a.Behaviour.RestoreBlocks(keep, func(ip netip.Addr) bool { lvl, _ := a.Allow.Match(ip, now); return lvl != "" })
	drop = append(drop, more...)
	// Which of them another node decided: a node of a group writes only its
	// own decisions to its group. A row that does not say (a build before
	// the mark kept it) is this gateway's own. When the marks cannot be
	// read, no kept block counts as its own.
	taken, err := a.Store.TakenBlocks(ctx)
	if err != nil {
		a.log.Error("kept behaviour blocks: the marks of own decisions are not read; no kept block is handed to a group as this node's own", "err", err)
		taken = taken[:0]
		for _, r := range keep {
			taken = append(taken, r.ClientKey)
		}
	}
	a.Behaviour.TakenBlocks(taken)
	if d := len(rows) - len(keep); d > 0 {
		a.log.Info("kept behaviour blocks dropped: net class does not match the geo data", "blocks", d)
	}
	for _, k := range drop {
		_ = a.Store.DeleteBlock(ctx, k)
	}
	if n > 0 {
		a.log.Info("kept behaviour blocks restored", "blocks", n)
	}
}

// dropAllowlistedBlocks ends running blocks of addresses on the allowlist:
// the allowlist always wins, also over a kept 7-day block.
func (a *App) dropAllowlistedBlocks() {
	if a.Behaviour == nil || a.Allow == nil {
		return
	}
	now := time.Now()
	if n := a.Behaviour.DropBlocks(func(ip netip.Addr) bool { lvl, _ := a.Allow.Match(ip, now); return lvl != "" }); n > 0 {
		a.log.Info("behaviour blocks of allowlisted addresses ended", "blocks", n)
	}
}

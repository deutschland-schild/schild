package impl

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/stored_blocks"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func newKept(t *testing.T) *keptBlocks {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	kept := newKeptBlocks(slog.New(slog.DiscardHandler))
	kept.store = st
	return kept
}

func keptBlock(n int) blockOp {
	return blockOp{put: &events.ActiveBlock{ClientKey: fmt.Sprintf("203.0.113.%d", n), KeyBits: 32, Source: decisions.Behaviour("path_probing"), Level: 6, DurationS: 7 * 86400,
		NetClass: netclass.Hosting, Incident: decisions.IncidentOfRecord(fmt.Sprintf("KEPT-%04d", n)), Since: time.Now().UTC().Format(time.RFC3339), Until: time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)}}
}

func keptRows(t *testing.T, k *keptBlocks) int {
	t.Helper()
	rows, err := stored_blocks.NewStoredBlocks(k.store).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

// The loop of a config ends with its context, and what was queued before is
// written by then. What comes after the last loop, from a request that is still on
// its way, is written at once: nobody would write it later.
func TestNoKeptBlockIsLostAtTheStop(t *testing.T) {
	k := newKept(t)
	for i := range 20 {
		k.ops <- keptBlock(i)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	k.run(ctx)
	if n := keptRows(t, k); n != 20 {
		t.Errorf("%d blocks kept at the stop, want 20", n)
	}
	k.queue(keptBlock(30))
	if n := keptRows(t, k); n != 21 {
		t.Errorf("%d blocks kept, want the one from after the stop too", n)
	}
}

// During a reload the loops of two configs write. The last word on a client is
// the one that stays: a put that overtook the delete would bring a released
// block back after a restart.
func TestTwoLoopsKeepTheOrder(t *testing.T) {
	k := newKept(t)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { k.run(ctx) })
	}
	for range 40 {
		for c := range 5 {
			op := keptBlock(c)
			k.queue(op)
			k.queue(blockOp{del: op.put.ClientKey})
		}
	}
	k.queue(keptBlock(9))
	cancel()
	wg.Wait()
	if n := keptRows(t, k); n != 1 {
		t.Errorf("%d blocks kept, want only the last one, which nobody released", n)
	}
}

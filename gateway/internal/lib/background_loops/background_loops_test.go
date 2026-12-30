package background_loops

import (
	"context"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// A panic in a background loop is logged and the loop starts again; it never
// ends the process, and the wait for the loops still ends with ctx.
func TestLoopPanicRestarts(t *testing.T) {
	old := restartAfter
	restartAfter = time.Millisecond
	t.Cleanup(func() { restartAfter = old })
	loops := &BackgroundLoops{Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	var runs atomic.Int32
	loops.Start(ctx, "test", func(ctx context.Context) {
		if runs.Add(1) < 3 {
			panic("parser bug")
		}
		<-ctx.Done()
	})
	deadline := time.Now().Add(5 * time.Second)
	for runs.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := runs.Load(); n != 3 {
		t.Fatalf("loop ran %d times, want 3 (two panics, then running)", n)
	}
	if loops.Wait(50*time.Millisecond) == nil {
		t.Fatal("Wait returned while the loop still runs")
	}
	cancel()
	if loops.Wait(5*time.Second) != nil {
		t.Fatal("loop did not end with its context")
	}
}

// A loop that panics while ctx ends does not start again.
func TestLoopNoRestartAfterCancel(t *testing.T) {
	old := restartAfter
	restartAfter = time.Hour
	t.Cleanup(func() { restartAfter = old })
	loops := &BackgroundLoops{Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	loops.Start(ctx, "test", func(context.Context) {
		cancel()
		panic("during shutdown")
	})
	if loops.Wait(5*time.Second) != nil {
		t.Fatal("loop waited for its restart after the context ended")
	}
}

// Each loop can be ended alone, and all of them at once. What ended runs no more when the
// call returns.
func TestStopEndsOneLoopOrAll(t *testing.T) {
	loops := new(BackgroundLoops)
	var running atomic.Int32
	untilTheEnd := func(ctx context.Context) {
		running.Add(1)
		<-ctx.Done()
		running.Add(-1)
	}
	stopFirst := loops.Start(t.Context(), "first", untilTheEnd)
	loops.Start(t.Context(), "second", untilTheEnd)
	loops.Start(t.Context(), "third", untilTheEnd)
	stopFirst()
	stopFirst() // a second call does nothing
	if got := loops.Running(); !slices.Equal(got, []string{"second", "third"}) {
		t.Errorf("run after the stop of the first: %v", got)
	}
	loops.Stop()
	if left := loops.Running(); left != nil || running.Load() != 0 {
		t.Errorf("run after Stop: %v, %d", left, running.Load())
	}
}

// Wait names what still runs, and sees a loop that begins while it waits.
func TestWaitNamesWhatStillRuns(t *testing.T) {
	loops := new(BackgroundLoops)
	finish := make(chan struct{})
	loops.Start(t.Context(), "first", func(context.Context) {
		loops.Start(t.Context(), "second", func(context.Context) { <-finish })
	})
	if left := loops.Wait(50 * time.Millisecond); !slices.Equal(left, []string{"second"}) {
		t.Errorf("still running: %v, want the second", left)
	}
	close(finish)
	if left := loops.Wait(5 * time.Second); left != nil {
		t.Errorf("still running: %v", left)
	}
}

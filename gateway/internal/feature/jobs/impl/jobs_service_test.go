package impl

import (
	"context"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// moduleWithJobs is a module of one config.
type moduleWithJobs struct {
	modules.SchildService
	jobs []jobs.GroupJob
}

func (m moduleWithJobs) GroupJobs() []jobs.GroupJob { return m.jobs }

// everyHour is a module with one job.
func everyHour(name string, run func(context.Context, *jobs.Run) error) moduleWithJobs {
	return moduleWithJobs{jobs: []jobs.GroupJob{{Name: name, Schedule: func() jobs.Schedule { return jobs.Schedule{Every: time.Hour} }, Run: run}}}
}

func connected(t *testing.T, state *JobsState, others ...modules.SchildService) *JobsService {
	t.Helper()
	s := NewJobsService(state)
	if err := s.Connect(append(others, s)); err != nil {
		t.Fatal(err)
	}
	return s
}

func eventually(t *testing.T, what string, holds func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !holds(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timeout waiting for %s", what)
		}
	}
}

// A reload in the middle of a run neither breaks it off nor begins it a second time, the
// next run is that of the new config, and the last stop ends the loops.
func TestAReloadKeepsTheRun(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c := &clock{t: utc("2026-11-22T10:00:00Z")}
	t.Cleanup(SetClock(c.now, time.Millisecond))
	state := NewJobsState(modules.SchildCore{Log: slog.New(slog.DiscardHandler)})
	storage := test_config.Storage(st)

	var oldRuns, newRuns, goneRuns atomic.Int32
	inRun, goOn, ended := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	gone := everyHour("gone", func(context.Context, *jobs.Run) error { goneRuns.Add(1); return nil })
	before := connected(t, state, storage, gone, everyHour("report", func(ctx context.Context, _ *jobs.Run) error {
		oldRuns.Add(1)
		close(inRun)
		<-goOn
		ended <- ctx.Err()
		return ctx.Err()
	}))
	after := connected(t, state, storage, everyHour("report", func(context.Context, *jobs.Run) error { newRuns.Add(1); return nil }))
	refused := connected(t, state, storage)

	before.Start()
	<-inRun
	eventually(t, "the other job", func() bool { return goneRuns.Load() == 1 })
	refused.Stop() // a config that never started
	after.Start()
	before.Stop()
	close(goOn)
	if err := <-ended; err != nil {
		t.Errorf("the reload broke off the run: %v", err)
	}
	eventually(t, "the note of the run", func() bool { _, ok := state.localNotes.Get("report.done"); return ok })
	c.add(time.Hour)
	eventually(t, "the next run", func() bool { return newRuns.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	if oldRuns.Load() != 1 || newRuns.Load() != 1 || goneRuns.Load() != 1 {
		t.Errorf("runs: %d of the config before, %d of the next, %d of the job that is gone; want 1 of each", oldRuns.Load(), newRuns.Load(), goneRuns.Load())
	}
	after.Stop()
	if left := state.loops.Running(); left != nil {
		t.Errorf("after the last stop: %v", left)
	}
}

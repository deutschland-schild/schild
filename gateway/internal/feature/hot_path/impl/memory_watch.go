package impl

import (
	"context"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
)

const (
	// memWatchEvery: a flood of uploads moves the container by hundreds of MiB in
	// a second, faster than a watch once per second can answer.
	memWatchEvery = 200 * time.Millisecond
	// memFreeEvery is the most often the Go heap is given back under pressure.
	memFreeEvery = 2 * time.Second
)

// watchMemory follows the account of the kernel: it moves the Go limit and sets
// the level of bodylimit.Pressure for the admissions (ADR-0003). Under pressure the Go
// heap is given back at once: after a burst most of it is free but not returned,
// the kernel counts it as used, and the level would never fall again. Without a
// brake the gauge says so (ADR-0003): 0 would look like calm.
func (s *HotPathState) watchMemory(ctx context.Context) {
	f := memlimit.Follower{Result: s.memory}
	var freed time.Time
	warned := false
	step := func() {
		st, ok := f.Follow()
		if !ok {
			s.Gate.SetMemoryPressure(bodylimit.PressureNone)
			s.metrics.MemoryPressure.Set(bodylimit.PressureUnknown)
			if !warned {
				warned = true
				if runtime.GOOS != "linux" {
					// A trial on a laptop: nothing to fix, so a note.
					s.log.Info("memory pressure brake not available on this system: it reads the memory limit of a Linux cgroup v2. Fine for a local trial; run schild for real traffic on Linux",
						"os", runtime.GOOS, "source", s.memory.Source, "total_mib", s.memory.Total>>20)
				} else {
					s.log.Warn("no memory pressure brake: no memory limit of a cgroup v2 can be read, so nothing slows the gateway down before the kernel kills it",
						"source", s.memory.Source, "total_mib", s.memory.Total>>20)
				}
			}
			return
		}
		level := bodylimit.Pressure(s.memory.Total, st.Held())
		s.Gate.SetMemoryPressure(level)
		if level != bodylimit.PressureNone && time.Since(freed) >= memFreeEvery {
			debug.FreeOSMemory()
			freed = time.Now()
		}
	}
	step()
	every(ctx, memWatchEvery, step)
}

// every runs f each interval until ctx ends.
func every(ctx context.Context, interval time.Duration, f func()) {
	ticks := time.NewTicker(interval)
	defer ticks.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks.C:
			f()
		}
	}
}

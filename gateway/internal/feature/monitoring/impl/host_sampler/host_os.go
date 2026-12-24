package host_sampler

import (
	"context"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

const (
	hostOSEvery      = 10 * time.Minute
	hostOSFirstRetry = 10 * time.Second // the time between two samples
)

// hostOS returns the OS that source knows, nil without one. The answer holds for ten
// minutes. Only at first is a missing one asked for again sooner, each time after twice as
// long: the source may start next to the monitoring and not know it yet at the first
// sample, but one that never will must not be asked at every sample.
func hostOS(source monitoring.OperatingSystemSource) func() *HostOS {
	var mu sync.Mutex
	var cached *HostOS
	var next time.Time
	retry := hostOSFirstRetry
	return func() *HostOS {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if now.Before(next) {
			return cached
		}
		if cached = askHostOS(source); cached != nil {
			retry = hostOSEvery
		}
		next = now.Add(retry)
		retry = min(2*retry, hostOSEvery)
		return cached
	}
}

func askHostOS(source monitoring.OperatingSystemSource) *HostOS {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	o, ok := source.OperatingSystem(ctx)
	if !ok || o.Name == "" {
		return nil
	}
	h := &HostOS{Source: "host_report", Name: trimTo(o.Name, 128), Kernel: trimTo(o.Kernel, 64), Arch: trimTo(o.Arch, 16), EOL: o.EOL}
	if o.SeenAt != "" {
		h.ReportAt = &o.SeenAt
	}
	return h
}

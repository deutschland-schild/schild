package impl

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

const (
	hostOSEvery      = 10 * time.Minute
	hostOSFirstRetry = 10 * time.Second // the time between two samples
)

// hostOS returns the OS of the latest local FEAT-16 host report, nil without
// the server check or a report. The answer holds for ten minutes. Only at first is a
// missing report asked for again sooner, each time after twice as long: the server
// check starts next to the monitoring and may not have read the reports at the
// first sample, but a server without any must not be asked at every sample.
func (s *MonitoringState) hostOS() func() *HostOS {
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
		if cached = s.readHostOS(); cached != nil {
			retry = hostOSEvery
		}
		next = now.Add(retry)
		retry = min(2*retry, hostOSEvery)
		return cached
	}
}

func (s *MonitoringState) readHostOS() *HostOS {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c := s.core.Load()
	reports, ok, err := modules.Find[servercheck.HostReports](c.Services())
	if err != nil {
		ratelog.Error(c.Log, "server check", "err", err)
	}
	if !ok {
		return nil
	}
	_, report, ok, err := reports.LocalReportRaw(ctx)
	if err != nil || !ok {
		return nil
	}
	var r struct {
		Host struct {
			OS struct {
				Name   string  `json:"name"`
				Kernel string  `json:"kernel"`
				Arch   string  `json:"arch"`
				EOL    *string `json:"eol"`
			} `json:"os"`
		} `json:"host"`
		Run struct {
			StartedAt string `json:"started_at"`
		} `json:"run"`
	}
	if json.Unmarshal(report, &r) != nil || r.Host.OS.Name == "" {
		return nil
	}
	o := r.Host.OS
	h := &HostOS{Source: "host_report", Name: trunc(o.Name, 128), Kernel: trunc(o.Kernel, 64), Arch: trunc(o.Arch, 16), EOL: o.EOL}
	if r.Run.StartedAt != "" {
		started := r.Run.StartedAt
		h.ReportAt = &started
	}
	return h
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

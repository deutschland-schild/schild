package impl

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

// lateReport is a server check whose report comes after a while.
type lateReport struct {
	servercheck.HostReports
	from  time.Time
	asked int
}

func (*lateReport) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (*lateReport) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (*lateReport) Start()                       {}
func (*lateReport) Stop()                        {}

func (r *lateReport) LocalReportRaw(context.Context) (servercheck.HostReportInfo, []byte, bool, error) {
	r.asked++
	if time.Now().Before(r.from) {
		return servercheck.HostReportInfo{}, nil, false, nil
	}
	return servercheck.HostReportInfo{}, []byte(`{"host": {"os": {"name": "Debian"}}}`), true, nil
}

// TestHostOSOfALateReport: the monitoring takes a sample every 10 s. A report that
// was not read at the first one is there at the next. A server without any is
// asked less and less, down to once in ten minutes.
func TestHostOSOfALateReport(t *testing.T) {
	for _, c := range []struct {
		after, seenBy time.Duration
		mostAsks      int
	}{
		{after: time.Second, seenBy: 10 * time.Second, mostAsks: 2 + 6*6},
		{after: 100 * time.Hour, mostAsks: 6 + 6*6},
	} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			reports := &lateReport{from: start.Add(c.after)}
			s := &MonitoringState{}
			s.connected.Store(&connectedModules{hostReports: reports})
			hostOS := s.hostOS()
			for ; time.Since(start) < 6*time.Hour; time.Sleep(10 * time.Second) {
				if got := hostOS() != nil; got != (c.seenBy > 0 && time.Since(start) >= c.seenBy) {
					t.Fatalf("report after %v: %v after %v", c.after, got, time.Since(start))
				}
			}
			if reports.asked > c.mostAsks {
				t.Errorf("report after %v: the server check was asked %d times in 6 hours, want at most %d", c.after, reports.asked, c.mostAsks)
			}
		})
	}
}

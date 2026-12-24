package for_cluster

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// AddVitals writes the numbers of the last minute into v. They are of this gateway alone, and
// nothing of it is stored or decided on.
func AddVitals(numbers monitoring.Monitor, v *cluster.GroupVitals, now time.Time) {
	n, err := numbers.Now("", now)
	if err != nil {
		return
	}
	v.RequestsPerS = n.Traffic.RequestsPerS
	v.StoppedShare, v.LatencyP95MS = n.Traffic.StoppedShare, n.Traffic.LatencyTotalP95MS
	if s := n.Server; s != nil {
		v.CPUUsage, v.MemoryUsedRatio = s.CPUUsage, s.MemoryUsedRatio
		if s.Disk != nil {
			r := s.Disk.UsedRatio
			v.DiskUsedRatio = &r
		}
	}
}

package for_monitoring

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

// OperatingSystemOfReport reads the operating system of this server from its newest report.
type OperatingSystemOfReport struct {
	reports servercheck.HostReports
}

func NewOperatingSystemOfReport(reports servercheck.HostReports) *OperatingSystemOfReport {
	return &OperatingSystemOfReport{reports: reports}
}

// OperatingSystem is false without a report, and with one that names no system.
func (o *OperatingSystemOfReport) OperatingSystem(ctx context.Context) (monitoring.OperatingSystem, bool) {
	_, report, ok, err := o.reports.LocalReportRaw(ctx)
	if err != nil || !ok {
		return monitoring.OperatingSystem{}, false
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
		return monitoring.OperatingSystem{}, false
	}
	system := r.Host.OS
	return monitoring.OperatingSystem{Name: system.Name, Kernel: system.Kernel, Arch: system.Arch, EOL: system.EOL, SeenAt: r.Run.StartedAt}, true
}

var _ monitoring.OperatingSystemSource = (*OperatingSystemOfReport)(nil)

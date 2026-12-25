package impl

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// OperatingSystemSource is the service itself.
func (s *ServerCheckService) OperatingSystemSource() monitoring.OperatingSystemSource { return s }

// OperatingSystem is the system of this server as its newest report names it. It is false
// without a report, and with one that names no system.
func (s *ServerCheckService) OperatingSystem(ctx context.Context) (monitoring.OperatingSystem, bool) {
	_, report, ok, err := s.LocalReportRaw(ctx)
	if err != nil || !ok {
		return monitoring.OperatingSystem{}, false
	}
	return operatingSystemOf(report)
}

func operatingSystemOf(report []byte) (monitoring.OperatingSystem, bool) {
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

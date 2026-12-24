package servercheck

import "context"

// HostReports is the module with the reports of the server check (FEAT-16). The monitoring
// reads the system of this server from its report. After a failure at the start there is no
// report.
type HostReports interface {
	// LocalReportRaw returns the newest report of this server; ok is false
	// without one.
	LocalReportRaw(ctx context.Context) (info HostReportInfo, report []byte, ok bool, err error)
}

// NoHostReports has no report. It stands for the module in a build without it.
var NoHostReports HostReports = noHostReports{}

type noHostReports struct{}

func (noHostReports) LocalReportRaw(context.Context) (info HostReportInfo, report []byte, ok bool, err error) {
	return info, nil, false, nil
}

// HostReportInfo is what a gateway tells the others of its newest report.
type HostReportInfo struct {
	Digest    string `json:"digest"`
	ReportID  string `json:"report_id"`
	StartedAt string `json:"started_at"`
	Hostname  string `json:"hostname"`
}

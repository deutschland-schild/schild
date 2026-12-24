package servercheck

import "context"

// HostReports are the reports of the server check (FEAT-16). After a failure at the start
// there is no report.
type HostReports interface {
	// LocalReportRaw returns the newest report of this server; ok is false
	// without one.
	LocalReportRaw(ctx context.Context) (info HostReportInfo, report []byte, ok bool, err error)
}

// HostReportInfo is what a gateway tells the others of its newest report.
type HostReportInfo struct {
	Digest    string `json:"digest"`
	ReportID  string `json:"report_id"`
	StartedAt string `json:"started_at"`
	Hostname  string `json:"hostname"`
}

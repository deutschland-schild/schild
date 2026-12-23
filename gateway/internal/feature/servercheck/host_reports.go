package servercheck

import (
	"context"
)

// HostReports is the module with the reports of the server check (FEAT-16).
// The group brings the report of each gateway to the others; the monitoring reads the system of this server from
// the report. Without host_check in schild.yaml there is no report, and none of
// another gateway is stored.
type HostReports interface {
	// LocalReportRaw returns the newest report of this server; ok is false
	// without one.
	LocalReportRaw(ctx context.Context) (info HostReportInfo, report []byte, ok bool, err error)
	// PeerDigest returns the digest of the stored report of another gateway,
	// "" without one.
	PeerDigest(ctx context.Context, node string) (string, error)
	// UpsertPeerReport checks and stores the report of another gateway.
	UpsertPeerReport(ctx context.Context, node, hostname, digest string, report []byte) error
	// RemovePeer drops what is stored of a gateway that left the group.
	RemovePeer(ctx context.Context, node string) error
}

// HostReportInfo is what a gateway tells the others of its newest report.
type HostReportInfo struct {
	Digest    string `json:"digest"`
	ReportID  string `json:"report_id"`
	StartedAt string `json:"started_at"`
	Hostname  string `json:"hostname"`
}

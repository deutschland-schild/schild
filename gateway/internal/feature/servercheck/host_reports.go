package servercheck

import (
	"context"
	"errors"
)

// HostReports is the module with the reports of the server check (FEAT-16).
// The group brings the report of each gateway to the others; the monitoring reads the system of this server from
// the report. After a failure at the start there is no report, and none of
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

// NoHostReports has no report and stores none. It stands for the module in a build
// without it.
var NoHostReports HostReports = noHostReports{}

type noHostReports struct{}

var errNoHostReports = errors.New("this build has no server check")

func (noHostReports) LocalReportRaw(context.Context) (info HostReportInfo, report []byte, ok bool, err error) {
	return info, nil, false, nil
}

// PeerDigest fails: "" would say that the report of the gateway is missing here, and the
// group would fetch it again and again.
func (noHostReports) PeerDigest(context.Context, string) (string, error) {
	return "", errNoHostReports
}

func (noHostReports) UpsertPeerReport(context.Context, string, string, string, []byte) error {
	return errNoHostReports
}

func (noHostReports) RemovePeer(context.Context, string) error { return nil }

// HostReportInfo is what a gateway tells the others of its newest report.
type HostReportInfo struct {
	Digest    string `json:"digest"`
	ReportID  string `json:"report_id"`
	StartedAt string `json:"started_at"`
	Hostname  string `json:"hostname"`
}

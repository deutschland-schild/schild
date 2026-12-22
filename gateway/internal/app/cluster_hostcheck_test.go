//go:build !release

package app_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	servercheck "github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/impl"
	"github.com/deutschland-schild/schild/gateway/internal/host/hostcheck"
)

// serverCheck is the server check of a gateway.
func serverCheck(h *apptest.Harness) *servercheck.ServerCheckService {
	return app.RunningModule[*servercheck.ServerCheckService](h.T, h.App)
}

func writeGatewayCheckReport(t *testing.T, dir, hostname, reportID string) []byte {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
	raw := []byte(fmt.Sprintf(`{
  "schema": "schild.host_report/0.1",
  "report_id": %q,
  "host": {
    "hostname": %q,
    "role": "gateway",
    "agent_key_id": null,
    "os": { "id": "debian", "version_id": "12", "name": "Debian GNU/Linux 12 (bookworm)", "kernel": "6.1.0", "arch": "x86_64", "eol": null }
  },
  "run": {
    "started_at": %q,
    "duration_ms": 120,
    "schild_version": "0.1.0",
    "eol_table": "2026-10-01",
    "as_root": false
  },
  "findings": [
    {
      "id": "ports.public_listener",
      "area": "ports",
      "severity": "medium",
      "status": "finding",
      "subject": "0.0.0.0:9100",
      "title": "Port 9100 könnte von außen erreichbar sein",
      "explanation": "Ein Dienst lauscht auf 0.0.0.0:9100.",
      "fix_command": null,
      "evidence": { "source": "ss" }
    }
  ],
  "inventory": []
}`, reportID, hostname, started))
	r, err := hostcheck.ParseReport(raw)
	if err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
	if _, err := hostcheck.WriteReport(dir, r, raw, 10); err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	return raw
}

// FEAT-15, FEAT-16: a gateway's local server-check report replicates to peers over
// the mesh on digest change, and finding acceptances/reopens sync both ways.
func TestGroupHostCheckSyncAndAccept(t *testing.T) {
	app.Parallel(t)
	nodes := newGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	dirA := filepath.Join(t.TempDir(), "reports-a")
	dirB := filepath.Join(t.TempDir(), "reports-b")
	a.extra += "\nhost_check:\n  report_dir: " + dirA + "\n"
	b.extra += "\nhost_check:\n  report_dir: " + dirB + "\n"
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	a.h.WaitFor("the nodes reach each other", func() bool { return a.h.App.Cluster.Synced() && b.h.App.Cluster.Synced() })

	ctx := context.Background()
	writeGatewayCheckReport(t, dirB, "web-2", "11111111-2222-4333-8444-555555555555")
	if err := serverCheck(b.h).ImportLocalReports(ctx); err != nil {
		t.Fatal(err)
	}

	bID := b.h.App.Cluster.ID()
	a.h.WaitFor("web-1 pulls web-2 server-check report", func() bool {
		d, err := serverCheck(a.h).Host(ctx, bID)
		return err == nil && d != nil && d.Report != nil && d.Host.Counts.Medium == 1
	})

	// Accept web-2's finding from web-1.
	if _, err := serverCheck(a.h).AcceptFinding(ctx, bID, "ports.public_listener", "0.0.0.0:9100", "behind firewall"); err != nil {
		t.Fatalf("accept on web-1: %v", err)
	}

	// web-2 applies the acceptance for its own local report via settings/host_accepted.
	b.h.WaitFor("web-2 applies acceptance made on web-1", func() bool {
		d, err := serverCheck(b.h).Host(ctx, "local")
		return err == nil && d != nil && d.Host.Counts.Medium == 0 && d.Host.Accepted == 1
	})

	// Reopen on web-2 and verify web-1 clears the acceptance too.
	if _, err := serverCheck(b.h).ReopenFinding(ctx, "local", "ports.public_listener", "0.0.0.0:9100"); err != nil {
		t.Fatalf("reopen on web-2: %v", err)
	}
	a.h.WaitFor("web-1 clears acceptance reopened on web-2", func() bool {
		d, err := serverCheck(a.h).Host(ctx, bID)
		return err == nil && d != nil && d.Host.Counts.Medium == 1 && d.Host.Accepted == 0
	})

	// Security check: oversized or forbidden-field peer reports are refused.
	bad := []byte(`{"schema":"schild.host_report/0.1","password":"leak"}`)
	if err := serverCheck(a.h).UpsertPeerReport(ctx, bID, "web-2", "", bad); err == nil {
		t.Fatalf("expected forbidden_field peer report to be refused")
	}
	oversize := []byte(strings.Repeat("a", contract.MaxHostReportBytes+1))
	if err := serverCheck(a.h).UpsertPeerReport(ctx, bID, "web-2", "", oversize); err == nil {
		t.Fatalf("expected oversized peer report to be refused")
	}
}

// TestGroupKeepsAcceptedFindingsWithoutHostCheck: a gateway without host_check
// stores what the group accepted. It must not take a finding for removed
// because it shows none itself.
func TestGroupKeepsAcceptedFindingsWithoutHostCheck(t *testing.T) {
	app.Parallel(t)
	nodes := newGroup(t, "web-1", "web-2")
	a, b := nodes[0], nodes[1]
	dir := filepath.Join(t.TempDir(), "reports")
	a.extra += "\nhost_check:\n  report_dir: " + dir + "\n"
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return a.h.App.Cluster.Addr() != "" })
	b.start(t)
	a.h.WaitFor("the nodes reach each other", func() bool { return a.h.App.Cluster.Synced() && b.h.App.Cluster.Synced() })

	ctx := context.Background()
	writeGatewayCheckReport(t, dir, "web-1", "11111111-2222-4333-8444-666666666666")
	if err := serverCheck(a.h).ImportLocalReports(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := serverCheck(a.h).AcceptFinding(ctx, "local", "ports.public_listener", "0.0.0.0:9100", ""); err != nil {
		t.Fatal(err)
	}
	b.h.WaitFor("web-2 stores the acceptance", func() bool {
		v, err := serverCheck(b.h).DumpClusterAccepted(ctx, b.h.App.Cluster.ID())
		return err == nil && strings.Contains(string(v), a.h.App.Cluster.ID()+"|ports.public_listener")
	})
	time.Sleep(3 * time.Second) // a removal would arrive within about a second
	d, err := serverCheck(a.h).Host(ctx, "local")
	if err != nil || d.Host.Accepted != 1 {
		t.Fatalf("web-1 lost the acceptance: %+v %v", d, err)
	}
}

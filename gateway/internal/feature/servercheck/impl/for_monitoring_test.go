//go:build !release

package impl

import (
	"reflect"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

func TestOperatingSystemOfReport(t *testing.T) {
	eol := "2028-06-30"
	for name, c := range map[string]struct {
		report string
		want   monitoring.OperatingSystem
		known  bool
	}{
		"complete": {`{"host": {"os": {"name": "Debian GNU/Linux 12 (bookworm)", "kernel": "6.1.0-25-amd64", "arch": "amd64", "eol": "2028-06-30"}}, "run": {"started_at": "2026-12-01T03:00:00Z"}}`,
			monitoring.OperatingSystem{Name: "Debian GNU/Linux 12 (bookworm)", Kernel: "6.1.0-25-amd64", Arch: "amd64", EOL: &eol, SeenAt: "2026-12-01T03:00:00Z"}, true},
		"name only": {`{"host": {"os": {"name": "Debian"}}}`, monitoring.OperatingSystem{Name: "Debian"}, true},
		"no name":   {report: `{"host": {"os": {"kernel": "6.1"}}}`},
		"no JSON":   {report: `{`},
	} {
		got, known := operatingSystemOf([]byte(c.report))
		if known != c.known || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, %v", name, got, known)
		}
	}
}

// TestOperatingSystemOfThisServer: it is not known without a report, and not when the reports
// cannot be read.
func TestOperatingSystemOfThisServer(t *testing.T) {
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	without, with := newGW(t, "web-1", now, 30), newGW(t, "web-2", now, 30)
	writeLocalReport(t, with, now)
	systemOf := func(g *testGW) (monitoring.OperatingSystem, bool) {
		return (&ServerCheckService{HostInventory: g.HostInventory}).OperatingSystem(t.Context())
	}
	if got, known := systemOf(without); known {
		t.Errorf("no report: %+v", got)
	}
	if got, known := systemOf(with); !known || got.Name != "Rocky Linux 9.4 (Blue Onyx)" || got.SeenAt != "2026-12-01T03:00:00Z" {
		t.Errorf("a report: %+v, %v", got, known)
	}
	for name, g := range map[string]*testGW{"none and a cause": without, "not to be read": with} {
		if err := g.db.Close(); err != nil {
			t.Fatal(err)
		}
		if got, known := systemOf(g); known || got != (monitoring.OperatingSystem{}) {
			t.Errorf("%s: %+v, %v", name, got, known)
		}
	}
}

package for_monitoring

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

// newestReport is the report of this server, "" for none.
type newestReport struct {
	report string
	err    error
}

func (r newestReport) LocalReportRaw(context.Context) (servercheck.HostReportInfo, []byte, bool, error) {
	return servercheck.HostReportInfo{}, []byte(r.report), r.report != "", r.err
}

func TestOperatingSystemOfReport(t *testing.T) {
	eol := "2028-06-30"
	for name, c := range map[string]struct {
		newest newestReport
		want   monitoring.OperatingSystem
		known  bool
	}{
		"complete": {newestReport{report: `{"host": {"os": {"name": "Debian GNU/Linux 12 (bookworm)", "kernel": "6.1.0-25-amd64", "arch": "amd64", "eol": "2028-06-30"}}, "run": {"started_at": "2026-12-01T03:00:00Z"}}`},
			monitoring.OperatingSystem{Name: "Debian GNU/Linux 12 (bookworm)", Kernel: "6.1.0-25-amd64", Arch: "amd64", EOL: &eol, SeenAt: "2026-12-01T03:00:00Z"}, true},
		"name only":        {newestReport{report: `{"host": {"os": {"name": "Debian"}}}`}, monitoring.OperatingSystem{Name: "Debian"}, true},
		"no name":          {newest: newestReport{report: `{"host": {"os": {"kernel": "6.1"}}}`}},
		"no JSON":          {newest: newestReport{report: `{`}},
		"no report":        {},
		"not to be read":   {newest: newestReport{report: `{"host": {"os": {"name": "Debian"}}}`, err: errors.New("disk")}},
		"none and a cause": {newest: newestReport{err: errors.New("disk")}},
	} {
		got, known := NewOperatingSystemOfReport(c.newest).OperatingSystem(t.Context())
		if known != c.known || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, %v", name, got, known)
		}
	}
}

package app

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
)

func TestLoopback(t *testing.T) {
	Parallel(t)
	for addr, want := range map[string]bool{
		"127.0.0.1:8788": true, "127.5.0.1:8788": true, "[::1]:8788": true, "localhost:8788": true,
		"0.0.0.0:8788": false, ":8788": false, "[::]:8788": false, "192.0.2.1:8788": false, "dash.example:8788": false, "nonsense": false,
	} {
		if got := Loopback(addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestWarnDashboardExposed(t *testing.T) {
	Parallel(t)
	on, off := true, false
	for _, c := range []struct {
		listen  string
		enabled *bool
		tls     bool
		warns   bool
		wantSub string
	}{
		{"0.0.0.0:8788", &on, false, true, "ssh -L"},
		{":8788", &on, false, true, "ssh -L"},
		{"10.8.0.1:8788", &on, true, true, "TLS active"},
		{"127.0.0.1:8788", &on, false, false, ""},
		{"0.0.0.0:8788", &off, false, false, ""},
	} {
		var b bytes.Buffer
		cfg := &config.Site{}
		cfg.Listen.Dashboard = c.listen
		cfg.Dashboard.Enabled = c.enabled
		if c.tls {
			cfg.Dashboard.TLS = config.DashboardTLS{CertFile: "/etc/schild/dash.crt", KeyFile: "/etc/schild/dash.key"}
		}
		WarnDashboardExposed(slog.New(slog.NewTextHandler(&b, nil)), cfg)
		if strings.Contains(b.String(), "not on loopback") != c.warns {
			t.Errorf("%+v: %q", c, b.String())
		}
		if c.wantSub != "" && !strings.Contains(b.String(), c.wantSub) {
			t.Errorf("%+v: %q missing %q", c, b.String(), c.wantSub)
		}
		if c.tls && strings.Contains(b.String(), "ssh -L") {
			t.Errorf("%+v: TLS warning should not suggest ssh -L: %q", c, b.String())
		}
	}
}

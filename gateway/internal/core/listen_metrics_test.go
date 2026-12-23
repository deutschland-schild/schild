package core

import (
	"bytes"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

func TestListenMetrics(t *testing.T) {
	freePort := func() string {
		t.Helper()
		_, port, err := net.SplitHostPort(testport.Free(t))
		if err != nil {
			t.Fatal(err)
		}
		return port
	}

	cases := []struct {
		name     string
		addr     func() string
		env      string
		wantErr  []string
		wantWarn string
	}{
		{
			name:    "unspecified 0.0.0.0 without switch refuses",
			addr:    func() string { return "0.0.0.0:" + freePort() },
			wantErr: []string{"127.0.0.1", metricsAnyInterfaceEnv + "=1"},
		},
		{
			name:    "unspecified empty host without switch refuses",
			addr:    func() string { return ":" + freePort() },
			wantErr: []string{"127.0.0.1", metricsAnyInterfaceEnv + "=1"},
		},
		{
			name:     "unspecified with switch opens and warns",
			addr:     func() string { return "0.0.0.0:" + freePort() },
			env:      "1",
			wantWarn: metricsAnyInterfaceEnv + "=1",
		},
		{
			name: "loopback opens without switch",
			addr: func() string { return "127.0.0.1:" + freePort() },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(metricsAnyInterfaceEnv, tc.env)
			addr := tc.addr()
			_, port, _ := net.SplitHostPort(addr)
			var logBuf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logBuf, nil))

			if len(tc.wantErr) > 0 {
				ln, err := listenMetrics(addr, log)
				if err == nil {
					_ = ln.Close()
					t.Fatalf("expected error, got nil")
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q missing %q", err.Error(), sub)
					}
				}
				return
			}

			ln, err := listenMetrics(addr, log)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 3*time.Second)
			if err != nil {
				t.Fatalf("listener on %s did not accept connections: %v", addr, err)
			}
			_ = conn.Close()
			if tc.wantWarn != "" && !strings.Contains(logBuf.String(), tc.wantWarn) {
				t.Errorf("expected warning containing %q, got %q", tc.wantWarn, logBuf.String())
			}
			if tc.wantWarn == "" && logBuf.Len() > 0 {
				t.Errorf("unexpected warning logged: %q", logBuf.String())
			}
		})
	}
}

func TestValidateCaddySiteMetricsGuard(t *testing.T) {
	t.Setenv(metricsAnyInterfaceEnv, "")
	disabled := false
	cfg := &config.Site{
		Listen:    config.SiteListen{Metrics: "0.0.0.0:9101"},
		Dashboard: config.Dashboard{Enabled: &disabled},
	}
	err := ValidateCaddySite(cfg)
	if err == nil || !strings.Contains(err.Error(), metricsAnyInterfaceEnv+"=1") {
		t.Fatalf("ValidateCaddySite err = %v, want %s=1 error", err, metricsAnyInterfaceEnv)
	}
	t.Setenv(metricsAnyInterfaceEnv, "1")
	if err := ValidateCaddySite(cfg); err != nil {
		t.Fatalf("ValidateCaddySite with env=1 err = %v, want nil", err)
	}
}

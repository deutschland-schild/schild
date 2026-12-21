package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/platform/testport"
)

func writeListenTestCert(t *testing.T, dir string) config.DashboardTLS {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "dash.crt")
	keyPath := filepath.Join(dir, "dash.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.DashboardTLS{CertFile: certPath, KeyFile: keyPath}
}

// TestListenDashboard verifies the runtime policy for listen.dashboard without
// depending on inContainer(): unspecified addresses without TLS require
// SCHILD_DASHBOARD_ANY_INTERFACE=1 (and warn), unspecified with TLS opens
// without the switch, and loopback always opens without the switch.
func TestListenDashboard(t *testing.T) {
	tlsCfg := writeListenTestCert(t, t.TempDir())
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
		tls      config.DashboardTLS
		env      string
		wantErr  []string
		wantWarn string
	}{
		{
			name:    "unspecified 0.0.0.0 without switch refuses",
			addr:    func() string { return "0.0.0.0:" + freePort() },
			wantErr: []string{"127.0.0.1", "dashboard.tls", dashboardAnyInterfaceEnv + "=1"},
		},
		{
			name:    "unspecified empty host without switch refuses",
			addr:    func() string { return ":" + freePort() },
			wantErr: []string{"127.0.0.1", "dashboard.tls", dashboardAnyInterfaceEnv + "=1"},
		},
		{
			name:     "unspecified with switch opens and warns",
			addr:     func() string { return "0.0.0.0:" + freePort() },
			env:      "1",
			wantWarn: dashboardAnyInterfaceEnv + "=1",
		},
		{
			name: "unspecified with TLS opens without switch",
			addr: func() string { return "0.0.0.0:" + freePort() },
			tls:  tlsCfg,
		},
		{
			name: "loopback opens without switch",
			addr: func() string { return "127.0.0.1:" + freePort() },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(dashboardAnyInterfaceEnv, tc.env)
			addr := tc.addr()
			_, port, _ := net.SplitHostPort(addr)
			var logBuf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logBuf, nil))
			srv := &http.Server{Addr: addr, Handler: http.NewServeMux(), ReadHeaderTimeout: 5 * time.Second}

			if len(tc.wantErr) > 0 {
				err := listenDashboard(srv, tc.tls, log)
				if err == nil {
					_ = srv.Close()
					t.Fatalf("expected error, got nil")
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q missing %q", err.Error(), sub)
					}
				}
				return
			}

			errc := make(chan error, 1)
			go func() { errc <- listenDashboard(srv, tc.tls, log) }()

			dialAddr := net.JoinHostPort("127.0.0.1", port)
			deadline := time.Now().Add(3 * time.Second)
			var connected bool
			for time.Now().Before(deadline) {
				select {
				case err := <-errc:
					t.Fatalf("listenDashboard exited early: %v", err)
				default:
				}
				conn, err := net.DialTimeout("tcp", dialAddr, 100*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					connected = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			_ = srv.Close()
			if err := <-errc; err != nil {
				t.Fatalf("listenDashboard returned error: %v", err)
			}
			if !connected {
				t.Fatalf("listener on %s did not accept connections", addr)
			}
			if tc.wantWarn != "" && !strings.Contains(logBuf.String(), tc.wantWarn) {
				t.Errorf("expected warning containing %q, got %q", tc.wantWarn, logBuf.String())
			}
			if tc.wantWarn == "" && logBuf.Len() > 0 {
				t.Errorf("unexpected warning logged: %q", logBuf.String())
			}
		})
	}
}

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
			srv := &http.Server{Addr: addr, Handler: http.NewServeMux(), ReadHeaderTimeout: 5 * time.Second}

			if len(tc.wantErr) > 0 {
				err := listenMetrics(srv, log)
				if err == nil {
					_ = srv.Close()
					t.Fatalf("expected error, got nil")
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q missing %q", err.Error(), sub)
					}
				}
				return
			}

			errc := make(chan error, 1)
			go func() { errc <- listenMetrics(srv, log) }()

			dialAddr := net.JoinHostPort("127.0.0.1", port)
			deadline := time.Now().Add(3 * time.Second)
			var connected bool
			for time.Now().Before(deadline) {
				select {
				case err := <-errc:
					t.Fatalf("listenMetrics exited early: %v", err)
				default:
				}
				conn, err := net.DialTimeout("tcp", dialAddr, 100*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					connected = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			_ = srv.Close()
			if err := <-errc; err != nil {
				t.Fatalf("listenMetrics returned error: %v", err)
			}
			if !connected {
				t.Fatalf("listener on %s did not accept connections", addr)
			}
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

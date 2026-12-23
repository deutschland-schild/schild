package impl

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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

func writeListenTestCert(t *testing.T, dir string) (certFile, keyFile string) {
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
	return certPath, keyPath
}

func listenTCP(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

// TestListenDashboard verifies the runtime policy for dashboard.listen without
// depending on inContainer(): unspecified addresses without TLS require
// SCHILD_DASHBOARD_ANY_INTERFACE=1 (and warn), unspecified with TLS opens
// without the switch, and loopback always opens without the switch.
func TestListenDashboard(t *testing.T) {
	certFile, keyFile := writeListenTestCert(t, t.TempDir())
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
		listener dashboard.Listener // without its address
		env      string
		wantErr  []string
		wantWarn string
	}{
		{
			name:    "unspecified 0.0.0.0 without switch refuses",
			addr:    func() string { return "0.0.0.0:" + freePort() },
			wantErr: []string{"127.0.0.1", "dashboard.tls", dashboard.AnyInterfaceEnv + "=1"},
		},
		{
			name:    "unspecified empty host without switch refuses",
			addr:    func() string { return ":" + freePort() },
			wantErr: []string{"127.0.0.1", "dashboard.tls", dashboard.AnyInterfaceEnv + "=1"},
		},
		{
			name:     "unspecified with switch opens and warns",
			addr:     func() string { return "0.0.0.0:" + freePort() },
			env:      "1",
			wantWarn: dashboard.AnyInterfaceEnv + "=1",
		},
		{
			name:     "unspecified with TLS opens without switch",
			addr:     func() string { return "0.0.0.0:" + freePort() },
			listener: dashboard.Listener{CertFile: certFile, KeyFile: keyFile},
		},
		{
			name: "loopback opens without switch",
			addr: func() string { return "127.0.0.1:" + freePort() },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(dashboard.AnyInterfaceEnv, tc.env)
			addr := tc.addr()
			tc.listener.Address = addr
			_, port, _ := net.SplitHostPort(addr)
			var logBuf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logBuf, nil))

			if len(tc.wantErr) > 0 {
				l, err := listenDashboard(listenTCP, tc.listener, log)
				if err == nil {
					_ = l.bound.Close()
					t.Fatalf("expected error, got nil")
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q missing %q", err.Error(), sub)
					}
				}
				return
			}

			l, err := listenDashboard(listenTCP, tc.listener, log)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.bound.Close() }()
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

package internal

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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
)

func TestWarnExposed(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		listen  string
		enabled bool
		tls     bool
		warns   bool
		wantSub string
	}{
		{"0.0.0.0:8788", true, false, true, "ssh -L"},
		{":8788", true, false, true, "ssh -L"},
		{"10.8.0.1:8788", true, true, true, "TLS active"},
		{"127.0.0.1:8788", true, false, false, ""},
		{"0.0.0.0:8788", false, false, false, ""},
	} {
		var b bytes.Buffer
		l := dashboard.Listener{Address: c.listen, Enabled: c.enabled}
		if c.tls {
			l.CertFile, l.KeyFile = "/etc/schild/dash.crt", "/etc/schild/dash.key"
		}
		warnExposed(l, slog.New(slog.NewTextHandler(&b, nil)))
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

// TestCertificateOfTheTestLabRefused: a gateway never serves its dashboard with a
// certificate of the test lab, whose key is public.
func TestCertificateOfTheTestLabRefused(t *testing.T) {
	t.Setenv(preflight.OverrideEnv, "")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Schild test CA (TEST ONLY)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dash.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"dash.example"}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(t.TempDir(), "dash.crt")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		err := CheckListener(dashboard.Listener{Enabled: on, Address: "127.0.0.1:8788", CertFile: certFile, KeyFile: "/missing.key"})
		if err == nil || !strings.Contains(err.Error(), certFileKey) || !strings.Contains(err.Error(), "refusing to start") {
			t.Errorf("dashboard on %v: %v", on, err)
		}
	}
}

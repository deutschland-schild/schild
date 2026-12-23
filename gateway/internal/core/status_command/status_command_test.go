package status_command

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestReadyURL: `schild status` asks wildcard listeners on loopback; an
// empty host (":9101") used to give "http://:9101/readyz", which never
// connects, so a running gateway showed as "not reachable".
func TestReadyURL(t *testing.T) {
	for addr, want := range map[string]string{
		"127.0.0.1:9101": "http://127.0.0.1:9101/readyz",
		"0.0.0.0:8788":   "http://127.0.0.1:8788/readyz",
		":9101":          "http://127.0.0.1:9101/readyz",
		"[::]:9101":      "http://[::1]:9101/readyz",
		"10.0.0.5:8788":  "http://10.0.0.5:8788/readyz",
		"localhost:8788": "http://localhost:8788/readyz",
		"[fd00::5]:8788": "http://[fd00::5]:8788/readyz",
	} {
		if got := readyURL(addr); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
	if got := readyURLWithScheme("10.0.0.5:8788", true); got != "https://10.0.0.5:8788/readyz" {
		t.Errorf("tls readyURL: %s, want https://10.0.0.5:8788/readyz", got)
	}
	if got := readyURLWithScheme("0.0.0.0:8788", true); got != "https://127.0.0.1:8788/readyz" {
		t.Errorf("tls wildcard readyURL: %s, want https://127.0.0.1:8788/readyz", got)
	}
}

func writeStatusTestCert(t *testing.T, dir, name string, dnsNames []string, ips []net.IP) (string, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPath := filepath.Join(dir, name+".crt")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPath, pair
}

func startReadyTLSServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tln := tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(tln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func TestProbeReadyTLS(t *testing.T) {
	dir := t.TempDir()

	// 1. DNS SAN only (no 127.0.0.1 IP SAN): ServerName must come from DNS SAN
	// while dialing the listen address 127.0.0.1:<port>.
	dnsCertPath, dnsCert := writeStatusTestCert(t, dir, "dns-only", []string{"dash.vpn.example"}, nil)
	dnsAddr := startReadyTLSServer(t, dnsCert)
	if got := probeReady(dnsAddr, dnsCertPath); got != "200 OK" {
		t.Errorf("DNS SAN probe: got %q, want 200 OK", got)
	}

	// 2. IP SAN only (no DNS SAN): ServerName falls back to IP SAN.
	ipCertPath, ipCert := writeStatusTestCert(t, dir, "ip-only", nil, []net.IP{net.ParseIP("10.8.0.1")})
	ipAddr := startReadyTLSServer(t, ipCert)
	if got := probeReady(ipAddr, ipCertPath); got != "200 OK" {
		t.Errorf("IP SAN probe: got %q, want 200 OK", got)
	}

	// 3. Mismatched cert: verification fails and returns an error state without aborting.
	if got := probeReady(dnsAddr, ipCertPath); got == "200 OK" || !strings.Contains(got, "not reachable") {
		t.Errorf("mismatched cert probe: got %q, want not reachable error state", got)
	}

	// 4. Missing cert file: returns a tls error state without aborting.
	if got := probeReady(dnsAddr, filepath.Join(dir, "missing.crt")); !strings.HasPrefix(got, "tls error:") {
		t.Errorf("missing cert probe: got %q, want tls error prefix", got)
	}
}

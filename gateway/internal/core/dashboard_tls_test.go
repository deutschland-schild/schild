//go:build !release

package core_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

func writeTestDashboardCert(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dash.vpn.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost", "dash.vpn.example"},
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
	certPath = filepath.Join(dir, "dash.crt")
	keyPath = filepath.Join(dir, "dash.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to parse generated test cert")
	}
	return certPath, keyPath, pool
}

// TestDashboardTLS verifies ADR-0007 on a real listener: HTTPS (TLS 1.3, key
// exchange X25519MLKEM768) answers, plain HTTP on the same port fails, TLS
// 1.2 is refused, the session cookie carries Secure + HttpOnly +
// SameSite=Strict, and dashboard.allowed_hosts still refuses a foreign Host
// header with 403 over TLS.
func TestDashboardTLS(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pool := writeTestDashboardCert(t, dir)
	settings := fmt.Sprintf(`{"allowed_hosts": ["dash.vpn.example"], "tls": {"cert_file": %q, "key_file": %q}}`, certPath, keyPath)
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"dashboard": settings}})

	tlsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}

	// 1. HTTPS answers (TLS 1.3).
	resp, err := tlsClient.Get("https://" + h.DashAddr + "/api/v0/auth/session")
	if err != nil {
		t.Fatalf("HTTPS GET failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS GET /api/v0/auth/session: status %d, want 200", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %v", resp.TLS)
	}
	// The key exchange is the post-quantum hybrid that Go offers by default
	// (#118). The integration API shares tlslisten.Wrap, so this covers it.
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("key exchange %v, want X25519MLKEM768", resp.TLS.CurveID)
	}

	// 2. Plain HTTP on the same port fails.
	plainClient := &http.Client{Timeout: 5 * time.Second}
	if pResp, pErr := plainClient.Get("http://" + h.DashAddr + "/api/v0/auth/session"); pErr == nil {
		_, _ = io.Copy(io.Discard, pResp.Body)
		pResp.Body.Close()
		if pResp.StatusCode == http.StatusOK {
			t.Fatalf("plain HTTP on TLS port unexpectedly succeeded with 200")
		}
	}

	// 3. TLS 1.2 is refused.
	tls12Client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
		},
	}
	if r12, err12 := tls12Client.Get("https://" + h.DashAddr + "/api/v0/auth/session"); err12 == nil {
		r12.Body.Close()
		t.Fatalf("TLS 1.2 was accepted (status %d), want handshake error", r12.StatusCode)
	}

	// 4. Session cookie over TLS carries Secure, HttpOnly, SameSite=Strict.
	body, _ := json.Marshal(map[string]string{
		"setup_code": h.SetupCode,
		"password":   h.Password,
	})
	req, _ := http.NewRequest("POST", "https://"+h.DashAddr+"/api/v0/auth/setup", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://"+h.DashAddr)
	loginResp, err := tlsClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS setup failed: %v", err)
	}
	b, _ := io.ReadAll(loginResp.Body)
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS setup: status %d (%s), want 200", loginResp.StatusCode, string(b))
	}
	var sessionCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "schild_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("no schild_session cookie set on HTTPS setup")
	}
	if !sessionCookie.Secure {
		t.Errorf("session cookie over TLS is missing Secure attribute")
	}
	if !sessionCookie.HttpOnly {
		t.Errorf("session cookie over TLS is missing HttpOnly attribute")
	}
	if sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie SameSite = %v, want Strict", sessionCookie.SameSite)
	}

	// 5. Host check over TLS (FEAT-12): foreign Host gets 403, allowed Host gets 200.
	foreignReq, _ := http.NewRequest("GET", "https://"+h.DashAddr+"/api/v0/auth/session", nil)
	foreignReq.Host = "evil.example"
	fResp, err := tlsClient.Do(foreignReq)
	if err != nil {
		t.Fatalf("HTTPS foreign Host request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, fResp.Body)
	fResp.Body.Close()
	if fResp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Host over TLS: status %d, want 403", fResp.StatusCode)
	}

	allowedReq, _ := http.NewRequest("GET", "https://"+h.DashAddr+"/api/v0/auth/session", nil)
	allowedReq.Host = "dash.vpn.example"
	aResp, err := tlsClient.Do(allowedReq)
	if err != nil {
		t.Fatalf("HTTPS allowed Host request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, aResp.Body)
	aResp.Body.Close()
	if aResp.StatusCode != http.StatusOK {
		t.Errorf("allowed Host over TLS: status %d, want 200", aResp.StatusCode)
	}
}

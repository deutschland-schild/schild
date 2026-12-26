//go:build !release

package test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/accesslocktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
)

// tlsBench is a gateway with HTTPS websites: certificates of the internal
// CA of Caddy, and a port of its own for HTTP.
type tlsBench struct {
	*reload_bench.ReloadBench
	httpPort string
	global   string
}

// newTLSBench starts a gateway. options are lines of the global options,
// "{http}" in them is the HTTP port.
func newTLSBench(t *testing.T, options, sites string) *tlsBench {
	t.Helper()
	_, hp, _ := net.SplitHostPort(apptest.FreeAddr(t))
	g := tlsGlobal(hp, options)
	b := &tlsBench{ReloadBench: &reload_bench.ReloadBench{Harness: apptest.New(t, apptest.Options{Listeners: true, Caddyfile: g + sites}), T: t}, httpPort: hp, global: g}
	b.WaitFor("the ingress of the start runs", func() bool {
		_, err := b.ReloadFile()
		return err == nil
	})
	return b
}

func tlsGlobal(httpPort, options string) string {
	return "{\n\thttp_port " + httpPort + "\n\tskip_install_trust\n" + options + "}\n"
}

// tlsSite is an HTTPS site block. tlsBody are the lines of its tls
// directive, body its directives ("" for schild and the backend).
func tlsSite(host, tlsBody, body string) string {
	t := "\ttls internal\n"
	if tlsBody != "" {
		t = "\ttls internal {\n" + tlsBody + "\t}\n"
	}
	if body == "" {
		body = "\tschild\n\treverse_proxy {backend}\n"
	}
	return "https://" + host + ":{port} {\n" + t + body + "}\n"
}

// get is one HTTPS request with the SNI sni and the Host host.
func (b *tlsBench) get(sni, host string, certs ...tls.Certificate) (int, uint16, error) {
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: sni, Certificates: certs}} //nolint:gosec // test against the internal CA
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "https://"+b.IngressAddr+"/", nil)
	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	resp, err := c.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.TLS.Version, nil
}

// plainHTTP is one request on the HTTP port.
func (b *tlsBench) plainHTTP(host string) (int, string) {
	c := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+b.httpPort+"/", nil)
	req.Host = host
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	s, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(s)
}

func (b *tlsBench) waitCert(host string, certs ...tls.Certificate) {
	b.T.Helper()
	b.WaitFor("a certificate for "+host, func() bool {
		_, _, err := b.get(host, host, certs...)
		return err == nil
	})
}

func (b *tlsBench) lock(id string) {
	b.T.Helper()
	pw := "korrekt-pferd-batterie"
	if _, err := apptest.AccessLockOf(b.T, b.Gateway).SetAccess(context.Background(), id, accesslocktest.AccessLockChange{
		Protection: access.Protection{Website: id, Scope: access.ScopeSite, Password: true}, Password: &pw, Actor: author.CLI}); err != nil {
		b.T.Fatal(err)
	}
}

// refused: the reload of text is refused, for the lock when forLock.
func (b *tlsBench) refused(name, text string, forLock bool) {
	b.T.Helper()
	b.Write(text)
	_, err := b.ReloadFile()
	if err == nil || forLock && !strings.Contains(err.Error(), "access lock") {
		b.T.Errorf("%s: %v", name, err)
	}
}

func (b *tlsBench) accepted(name, text string) {
	b.T.Helper()
	b.Write(text)
	if _, err := b.ReloadFile(); err != nil {
		b.T.Errorf("%s: %v", name, err)
	}
}

// testCA writes a CA to dir and returns its path and a client certificate
// of it. TEST ONLY.
func testCA(t *testing.T, dir string) (string, tls.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "reload test TEST ONLY CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ct := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "client"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cder, err := x509.CreateCertificate(rand.Reader, ct, ca, &ck.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return path, tls.Certificate{Certificate: [][]byte{cder}, PrivateKey: ck}
}

// testLeaf writes a self-signed certificate for host to dir. TEST ONLY. Caddy
// refuses a root that ends before its intermediate, so it lasts a year.
func testLeaf(t *testing.T, dir, host string) (certPath, keyPath string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: host + " TEST ONLY"}, DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, host+".pem"), filepath.Join(dir, host+".key")
	for path, block := range map[string]*pem.Block{certPath: {Type: "CERTIFICATE", Bytes: der}, keyPath: {Type: "EC PRIVATE KEY", Bytes: kder}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

// TestIngressReloadKeepsLockOverHTTPS: while a website has an access lock,
// a reload changes neither its routes nor what TLS asks of a client before
// them, and other websites change as before.
func TestIngressReloadKeepsLockOverHTTPS(t *testing.T) {
	// Without HTTP/3, so a test needs no UDP port.
	const h12 = "\tservers {\n\t\tprotocols h1 h2\n\t}\n"
	const noRedirects = "\tauto_https disable_redirects\n" + h12
	t.Run("blocks", func(t *testing.T) {
		own, shop := tlsSite("intern.example", "", ""), tlsSite("shop.example", "", "")
		b := newTLSBench(t, noRedirects, own+shop)
		b.waitCert("intern.example")
		b.lock("intern.example")
		g := b.global
		locked := func(when string) {
			t.Helper()
			if code, _, err := b.get("intern.example", "intern.example"); err != nil || code != http.StatusServiceUnavailable {
				t.Fatalf("%s: intern.example answers %d %v", when, code, err)
			}
		}
		locked("before")
		for _, c := range []struct {
			name, text string
			forLock    bool
		}{
			{"a branch without schild", g + tlsSite("intern.example", "", "\thandle /open/* {\n\t\trespond \"open\"\n\t}\n\thandle {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n") + shop, true},
			{"schild is gone", g + tlsSite("intern.example", "", "\trespond \"open\"\n") + shop, true},
			{"a wildcard block without schild", g + own + shop + tlsSite("*.example", "", "\trespond \"open\"\n"), true},
			{"an http block for the name on the port", g + own + shop + "http://intern.example:{port} {\n\trespond \"open\"\n}\n", false},
			{"an http block without a host on the port", g + own + shop + "http://:{port} {\n\trespond \"open\"\n}\n", false},
		} {
			b.refused(c.name, c.text, c.forLock)
			locked(c.name)
		}
		// Other websites change as before, also with TLS settings of
		// their own.
		b.accepted("a new website", g+own+shop+tlsSite("neu.example", "", ""))
		b.accepted("a new website with TLS settings of its own", g+own+shop+tlsSite("neu.example", "\t\tprotocols tls1.3\n", ""))
		b.accepted("another website gains a host", g+own+tlsSite("shop.example:{port}, https://www.shop.example", "", ""))
		locked("after the reloads")
	})
	t.Run("tls settings", func(t *testing.T) {
		own, shop := tlsSite("intern.example", "\t\tprotocols tls1.3\n", ""), tlsSite("shop.example", "", "")
		b := newTLSBench(t, noRedirects, own+shop)
		b.waitCert("intern.example")
		b.lock("intern.example")
		b.refused("the TLS versions of the block", b.global+tlsSite("intern.example", "\t\tprotocols tls1.2 tls1.2\n", "")+shop, true)
		b.refused("automatic HTTPS off", tlsGlobal(b.httpPort, "\tauto_https off\n"+h12)+own+shop, false)
		if code, v, err := b.get("intern.example", "intern.example"); err != nil || code != http.StatusServiceUnavailable || v != tls.VersionTLS13 {
			t.Fatalf("after: %d, TLS %#x, %v", code, v, err)
		}
	})
	t.Run("client certificates", func(t *testing.T) {
		caPath, client := testCA(t, t.TempDir())
		mtls := "\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrust_pool file " + caPath + "\n\t\t}\n"
		own, shop := tlsSite("intern.example", mtls, ""), tlsSite("shop.example", "", "")
		b := newTLSBench(t, noRedirects, own+shop)
		b.waitCert("intern.example", client)
		b.waitCert("shop.example")
		b.lock("intern.example")
		closed := func(when string) {
			t.Helper()
			if code, _, err := b.get("intern.example", "intern.example", client); err != nil || code != http.StatusServiceUnavailable {
				t.Fatalf("%s: with the certificate: %d %v", when, code, err)
			}
			if code, _, err := b.get("intern.example", "intern.example"); err == nil {
				t.Fatalf("%s: without a certificate the handshake passes, %d", when, code)
			}
			// Another SNI with the Host of the website.
			if code, _, err := b.get("shop.example", "intern.example"); err != nil || code != http.StatusMisdirectedRequest {
				t.Fatalf("%s: with the SNI of another website: %d %v", when, code, err)
			}
		}
		closed("before")
		b.refused("the client certificate is gone", b.global+tlsSite("intern.example", "", "")+shop, true)
		closed("after the first")
		b.refused("strict_sni_host off", strings.Replace(b.global, "protocols h1 h2\n", "protocols h1 h2\n\t\tstrict_sni_host insecure_off\n", 1)+own+shop, true)
		closed("after the second")
		// Another website may ask for client certificates of its own.
		b.accepted("a new website with client certificates", b.global+own+shop+tlsSite("neu.example", mtls, ""))
		closed("after the third")
	})
	t.Run("redirects", func(t *testing.T) {
		own, shop := tlsSite("intern.example", "", ""), tlsSite("shop.example", "", "")
		b := newTLSBench(t, "", own+shop)
		b.waitCert("intern.example")
		b.lock("intern.example")
		g := b.global
		httpBlock := func(addr string) string { return "http://" + addr + ":" + b.httpPort + " {\n\trespond \"open\"\n}\n" }
		redirects := func(when string) {
			t.Helper()
			if code, body := b.plainHTTP("intern.example"); code != http.StatusPermanentRedirect {
				t.Fatalf("%s: http://intern.example answers %d %q", when, code, body)
			}
			if code, _, err := b.get("intern.example", "intern.example"); err != nil || code != http.StatusServiceUnavailable {
				t.Fatalf("%s: https://intern.example answers %d %v", when, code, err)
			}
		}
		redirects("before")
		for _, c := range []struct{ name, text string }{
			{"an http block for the name", g + own + shop + httpBlock("intern.example")},
			{"an http block without a host", g + own + shop + httpBlock("")},
			{"a wildcard http block", g + own + shop + httpBlock("*.example")},
		} {
			b.refused(c.name, c.text, false)
			redirects(c.name)
		}
		b.accepted("an http block for another name", g+own+shop+httpBlock("other.example"))
		redirects("with the http block")
		b.refused("the redirects are off", tlsGlobal(b.httpPort, "\tauto_https disable_redirects\n")+own+shop+httpBlock("other.example"), true)
		b.refused("the http block gains the name", g+own+shop+"http://other.example:"+b.httpPort+", http://intern.example:"+b.httpPort+" {\n\trespond \"open\"\n}\n", true)
		redirects("after")
	})
	t.Run("the HTTP port", func(t *testing.T) {
		// A server that listens on the HTTP port alone speaks no TLS: the
		// lock page and the password would travel in clear text.
		site := "intern.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
		b := newTLSBench(t, "\tlocal_certs\n"+noRedirects, site)
		b.waitCert("intern.example")
		b.lock("intern.example")
		b.refused("the HTTP port is the port of the website", tlsGlobal("{port}", "\tlocal_certs\n"+noRedirects)+site, true)
		if code, _, err := b.get("intern.example", "intern.example"); err != nil || code != http.StatusServiceUnavailable {
			t.Fatalf("after: %d %v", code, err)
		}
	})
	t.Run("a website turns TLS on for the port", func(t *testing.T) {
		own := "http://intern.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
		b := newTLSBench(t, "\tlocal_certs\n"+noRedirects, own)
		b.lock("intern.example")
		plain := func(when string) {
			t.Helper()
			if code, body := apptest.GetHost(t, "http://"+b.IngressAddr+"/", "intern.example"); code != http.StatusServiceUnavailable {
				t.Fatalf("%s: http://intern.example answers %d %q", when, code, body)
			}
		}
		plain("before")
		b.refused("a website with TLS on the port", b.global+own+"neu.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n", true)
		plain("after")
		b.accepted("another website without TLS", b.global+own+"http://neu.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n")
		plain("with the other website")
	})
	t.Run("the CA of the client certificates", func(t *testing.T) {
		dir := t.TempDir()
		rootCert, rootKey := testLeaf(t, dir, "root.example")
		mtls := "\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrust_pool pki_root local\n\t\t}\n"
		site := tlsSite("intern.example", mtls, "")
		b := newTLSBench(t, noRedirects, site)
		b.lock("intern.example")
		pki := "\tpki {\n\t\tca local {\n\t\t\troot {\n\t\t\t\tcert " + rootCert + "\n\t\t\t\tkey " + rootKey + "\n\t\t\t}\n\t\t}\n\t}\n"
		b.refused("another root of the local CA", tlsGlobal(b.httpPort, noRedirects+pki)+site, true)
	})
	t.Run("other websites", func(t *testing.T) {
		// What the adapter changes for a locked website when another one
		// comes: a policy with its name, the number of its certificate,
		// the server of the redirects.
		dir := t.TempDir()
		ownCert, ownKey := testLeaf(t, dir, "intern.example")
		newCert, newKey := testLeaf(t, dir, "aaa.example")
		site := func(addr, pre string) string { return addr + " {\n" + pre + "\tschild\n\treverse_proxy {backend}\n}\n" }
		own := site("https://intern.example:{port}", "\ttls "+ownCert+" "+ownKey+"\n")
		local := site("intern.localhost:{port}", "")
		b := newTLSBench(t, "\tservers {\n\t\ttrusted_proxies static 10.0.0.0/8\n\t}\n", own+local)
		b.waitCert("intern.example")
		b.lock("intern.example")
		b.lock("intern.localhost")
		g := b.global
		b.accepted("the first website with an issuer of its own", g+own+local+site("neu.localhost:{port}", "\ttls internal\n"))
		b.accepted("a website with a certificate of its own, before it in the file", g+site("https://aaa.example:{port}", "\ttls "+newCert+" "+newKey+"\n")+own+local)
		b.accepted("the first http block", g+own+local+"http://plain.example:"+b.httpPort+" {\n\trespond \"plain\"\n}\n")
		b.accepted("a named route of another website", g+"&(app) {\n\treverse_proxy {backend}\n}\n"+own+local+site("https://neu.example:{port}", "\ttls internal\n\tinvoke app\n"))
		b.accepted("back", g+own+local)
		for _, host := range []string{"intern.example", "intern.localhost"} {
			if code, _, err := b.get(host, host); err != nil || code != http.StatusServiceUnavailable {
				t.Fatalf("%s answers %d %v", host, code, err)
			}
		}
		if code, body := b.plainHTTP("intern.example"); code != http.StatusPermanentRedirect {
			t.Fatalf("http://intern.example answers %d %q", code, body)
		}
	})
}

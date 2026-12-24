package caddymodule

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

func adapt(t *testing.T, caddyfile string) []byte {
	t.Helper()
	p := embedded_caddy.WriteFile(t, t.TempDir(), "Caddyfile", caddyfile)
	b, _, err := ReadCaddyfile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestIngressServes loads a Caddyfile with several sites, a probe-block
// snippet, a storage folder via file_server, handle_errors and a JSON access
// log, and serves it through the embedded Caddy with the schild directive.
func TestIngressServes(t *testing.T) {
	var appHits, apiHits atomic.Int64
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appHits.Add(1)
		fmt.Fprintf(w, "app %s", r.URL.Path)
	}))
	defer app.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer api.Close()
	dir := embedded_caddy.Dir(t)
	embedded_caddy.WriteFile(t, dir, "storage/report.txt", "file from storage\n")
	embedded_caddy.WriteFile(t, dir, "static/index.html", "<p>static</p>\n")
	addr := testport.Free(t)
	p := embedded_caddy.Port(addr)
	accessLog := filepath.Join(dir, "log", "access.log")
	caddyfile := fmt.Sprintf(`{
	auto_https off
	http_port %[1]s
}

(schild) {
	schild
}

(probes) {
	@probes path /.env /wp-login.php /.git/*
	respond @probes 404
}

(logging) {
	log {
		output file %[2]s
		format json
	}
}

http://app.example.test:%[1]s, http://www.app.example.test:%[1]s {
	import schild
	import probes
	import logging
	encode gzip
	header X-Site app
	handle_path /storage/* {
		root * %[3]s
		file_server
	}
	reverse_proxy %[4]s
	handle_errors {
		respond "Fehler {err.status_code}" {err.status_code}
	}
}

http://api.example.test:%[1]s {
	import schild
	import logging
	reverse_proxy %[5]s
}

http://static.example.test:%[1]s {
	import logging
	root * %[6]s
	file_server
}
`, p, accessLog, filepath.Join(dir, "storage"), strings.TrimPrefix(app.URL, "http://"), strings.TrimPrefix(api.URL, "http://"), filepath.Join(dir, "static"))
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", caddyfile)
	ing, err := PrepareIngress(IngressOptions{Caddyfile: cf, DefaultStorage: filepath.Join(dir, "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	if len(ing.Check.Sites) != 3 || len(ing.Check.Warnings) == 0 {
		t.Fatalf("check: %+v", ing.Check)
	}
	g := embedded_caddy.NewGate(t)
	embedded_caddy.Bind(t, g)
	if err := embedded_caddy.Load(ing.JSON); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()
	c := &http.Client{}
	base := "http://" + addr
	host := "app.example.test:" + p
	if r := embedded_caddy.Fetch(t, c, base+"/hello", host, nil); r.Status != 200 || r.Body != "app /hello" || r.Header.Get("X-Site") != "app" {
		t.Fatalf("app: %+v", r)
	}
	if r := embedded_caddy.Fetch(t, c, base+"/hello", "www.app.example.test:"+p, nil); r.Status != 200 {
		t.Fatalf("www: %+v", r)
	}
	if r := embedded_caddy.Fetch(t, c, base+"/storage/report.txt", host, nil); r.Status != 200 || r.Body != "file from storage\n" {
		t.Fatalf("storage: %+v", r)
	}
	// The probe snippet answers what schild lets through; schild runs first
	// and stops what the CRS catches (autoblock).
	if r := embedded_caddy.Fetch(t, c, base+"/wp-login.php", host, nil); r.Status != 404 {
		t.Fatalf("probe: %d", r.Status)
	}
	if r := embedded_caddy.Fetch(t, c, base+"/.env", host, nil); r.Status != 403 {
		t.Fatalf("probe caught by schild: %d", r.Status)
	}
	// file_server 404 goes through handle_errors as in stock Caddy.
	if r := embedded_caddy.Fetch(t, c, base+"/storage/missing.txt", host, nil); r.Status != 404 || r.Body != "Fehler 404" {
		t.Fatalf("handle_errors: %+v", r)
	}
	if r := embedded_caddy.Fetch(t, c, base+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", host, nil); r.Status != 403 || !strings.Contains(r.Body, "Vorfallnummer") {
		t.Fatalf("xss on app: %d", r.Status)
	}
	if r := embedded_caddy.Fetch(t, c, base+"/v1/items", "api.example.test:"+p, map[string]string{"Accept": "application/json"}); r.Status != 200 || r.Body != `{"ok":true}` {
		t.Fatalf("api: %+v", r)
	}
	if r := embedded_caddy.Fetch(t, c, base+"/v1/items?id=1%27%20OR%20%271%27=%271", "api.example.test:"+p, map[string]string{"Accept": "application/json"}); r.Status != 403 ||
		!strings.Contains(r.Header.Get("Content-Type"), "problem+json") {
		t.Fatalf("sqli on api: %+v", r)
	}
	if r := embedded_caddy.Fetch(t, c, base+"/", "static.example.test:"+p, nil); r.Status != 200 || r.Body != "<p>static</p>\n" {
		t.Fatalf("static: %+v", r)
	}
	if appHits.Load() != 2 || apiHits.Load() != 1 {
		t.Fatalf("backend hits app %d api %d", appHits.Load(), apiHits.Load())
	}
	// Everything of app and api passed the one gate (static has no schild).
	if n := embedded_caddy.RequestsSettled(t, g, 9); n != 9 {
		t.Fatalf("gate requests %d, want 9", n)
	}
	// The JSON access log is Caddy's, with the status schild answered.
	var lines []map[string]any
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		lines = readJSONLines(t, accessLog)
		if len(lines) >= 10 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(lines) < 10 {
		t.Fatalf("access log has %d lines", len(lines))
	}
	statuses := map[float64]int{}
	for _, l := range lines {
		if lg, _ := l["logger"].(string); !strings.HasPrefix(lg, "http.log.access") {
			t.Fatalf("access log line from logger %v", l["logger"])
		}
		req, _ := l["request"].(map[string]any)
		if req == nil || req["remote_ip"] == nil || req["uri"] == nil {
			t.Fatalf("access log line without request: %v", l)
		}
		st, _ := l["status"].(float64)
		statuses[st]++
	}
	if statuses[403] != 3 || statuses[404] != 2 || statuses[200] != 5 {
		t.Fatalf("access log statuses %v", statuses)
	}
}

func readJSONLines(t testing.TB, p string) []map[string]any {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			t.Fatalf("access log line is not JSON: %s", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

// TestIngressTLSInternal: Caddy's internal issuer (a local ACME-less CA)
// issues the site certificate into ingress.storage; a restart with the same
// storage reuses the certificate instead of issuing a new one.
func TestIngressTLSInternal(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "tls ok") }))
	defer backend.Close()
	g := embedded_caddy.NewGate(t)
	embedded_caddy.Bind(t, g)
	dir := embedded_caddy.Dir(t)
	storage := filepath.Join(dir, "caddy-data")
	httpsAddr, httpAddr := testport.Free(t), testport.Free(t)
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", fmt.Sprintf(`{
	servers {
		protocols h1 h2
	}
	skip_install_trust
	https_port %s
	http_port %s
}

(schild) {
	schild
}

secure.example.test {
	tls internal
	import schild
	reverse_proxy %s
}
`, embedded_caddy.Port(httpsAddr), embedded_caddy.Port(httpAddr), strings.TrimPrefix(backend.URL, "http://")))
	serial := func() string {
		ing, err := PrepareIngress(IngressOptions{Caddyfile: cf, Storage: storage, DefaultStorage: filepath.Join(dir, "unused")})
		if err != nil {
			t.Fatal(err)
		}
		if err := embedded_caddy.Load(ing.JSON); err != nil {
			t.Fatal(err)
		}
		defer embedded_caddy.Stop()
		var pool *x509.CertPool
		var leaf string
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if pool == nil {
				if pem, err := os.ReadFile(filepath.Join(storage, "pki", "authorities", "local", "root.crt")); err == nil {
					pool = x509.NewCertPool()
					pool.AppendCertsFromPEM(pem)
				}
			}
			if pool != nil {
				tr := &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "secure.example.test", MinVersion: tls.VersionTLS12},
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, httpsAddr)
					},
				}
				c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
				resp, err := c.Get("https://secure.example.test/")
				if err == nil {
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					tr.CloseIdleConnections()
					if resp.StatusCode != 200 || string(b) != "tls ok" {
						t.Fatalf("tls: %d %s", resp.StatusCode, b)
					}
					leaf = resp.TLS.PeerCertificates[0].SerialNumber.String()
					break
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		if leaf == "" {
			t.Fatal("no TLS answer from the internal issuer setup")
		}
		return leaf
	}
	first := serial()
	certs, _ := filepath.Glob(filepath.Join(storage, "certificates", "local", "secure.example.test", "*.crt"))
	if len(certs) != 1 {
		t.Fatalf("certificate not in ingress.storage: %v", certs)
	}
	if second := serial(); second != first {
		t.Fatalf("certificate reissued on restart: %s then %s", first, second)
	}
	if n := embedded_caddy.RequestsSettled(t, g, 2); n != 2 {
		t.Fatalf("TLS requests through the gate: %d", n)
	}
}

func TestCaddyVersion(t *testing.T) {
	if v := CaddyVersion(); v == "" {
		t.Fatal("empty Caddy version")
	}
}

// ADR-0014 re-measurement, finding 1, at runtime: handle_errors is server-wide.
// With schild inside handle_errors, an error of a site without schild (a
// file_server 404 of a static site) is inspected before the error route
// proxies it, and a request the site's schild already passed is not
// evaluated a second time when a later handler fails.
func TestIngressHandleErrorsServerWide(t *testing.T) {
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/fail" {
			w.WriteHeader(200)
		}
		fmt.Fprintf(w, "backend %s", r.URL.Path)
	}))
	defer backend.Close()
	dir := embedded_caddy.Dir(t)
	embedded_caddy.WriteFile(t, dir, "static/index.html", "<p>static</p>\n")
	addr := testport.Free(t)
	p := embedded_caddy.Port(addr)
	be := strings.TrimPrefix(backend.URL, "http://")
	caddyfile := fmt.Sprintf(`{
	auto_https off
	http_port %[1]s
}

(schild) {
	schild
}

http://:%[1]s {
	import schild
	error /boom 500
	reverse_proxy %[2]s
	handle_errors {
		import schild
		reverse_proxy %[2]s
	}
}

http://b.example.test:%[1]s {
	root * %[3]s
	file_server
}
`, p, be, filepath.Join(dir, "static"))
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", caddyfile)
	ing, err := PrepareIngress(IngressOptions{Caddyfile: cf, DefaultStorage: filepath.Join(dir, "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	g := embedded_caddy.NewGate(t)
	embedded_caddy.Bind(t, g)
	if err := embedded_caddy.Load(ing.JSON); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()
	c := &http.Client{}
	base := "http://" + addr
	bhost := "b.example.test:" + p
	// Attack on a missing file of the static site: the error route's schild stops it.
	if r := embedded_caddy.Fetch(t, c, base+"/missing?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", bhost, nil); r.Status != 403 {
		t.Fatalf("attack through another site's error: %d %q", r.Status, r.Body)
	}
	if hits.Load() != 0 {
		t.Fatalf("backend reached by an uninspected error: %d", hits.Load())
	}
	// A clean missing file is inspected once and proxied by handle_errors.
	if r := embedded_caddy.Fetch(t, c, base+"/missing", bhost, nil); r.Status != 200 || r.Body != "backend /missing" {
		t.Fatalf("clean error route: %+v", r)
	}
	before := embedded_caddy.RequestsSettled(t, g, 0)
	// The guarded site's own error: one evaluation (the site's), not two.
	if r := embedded_caddy.Fetch(t, c, base+"/boom", "a.example.test:"+p, nil); r.Status != 200 || r.Body != "backend /boom" {
		t.Fatalf("own error: %+v", r)
	}
	if n := embedded_caddy.RequestsSettled(t, g, before+1) - before; n != 1 {
		t.Fatalf("evaluations for one request: %d, want 1", n)
	}
	if hits.Load() != 2 {
		t.Fatalf("backend hits %d, want 2", hits.Load())
	}
}

// TestIngressRequestBodyLimit413: a
// body over Caddy's request_body max_size is answered 413 as by stock
// Caddy, not 400 body_read_error; a body within the limit is forwarded.
func TestIngressRequestBodyLimit413(t *testing.T) {
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	dir := embedded_caddy.Dir(t)
	addr := testport.Free(t)
	p := embedded_caddy.Port(addr)
	caddyfile := fmt.Sprintf(`{
	auto_https off
	http_port %[1]s
}

(schild) {
	schild
}

http://a.example.test:%[1]s {
	import schild
	request_body {
		max_size 1KB
	}
	reverse_proxy %[2]s
	handle_errors {
		import schild
		respond "{err.status_code}" {err.status_code}
	}
}
`, p, strings.TrimPrefix(backend.URL, "http://"))
	ing, err := PrepareIngress(IngressOptions{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile", caddyfile), DefaultStorage: filepath.Join(dir, "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	g := embedded_caddy.NewGate(t)
	embedded_caddy.Bind(t, g)
	if err := embedded_caddy.Load(ing.JSON); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()
	post := func(n int, chunked bool) int {
		t.Helper()
		var body io.Reader = strings.NewReader("text=" + strings.Repeat("a", n))
		if chunked {
			body = io.MultiReader(body) // unknown length: Transfer-Encoding chunked
		}
		req, _ := http.NewRequest("POST", "http://"+addr+"/form", body)
		req.Host = "a.example.test:" + p
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
		req.Header.Set("Accept", "text/html")
		var resp *http.Response
		for i := 0; i < 100; i++ {
			if resp, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := post(500, false); s != 200 {
		t.Fatalf("body within the limit: %d", s)
	}
	for _, chunked := range []bool{false, true} {
		if s := post(4000, chunked); s != http.StatusRequestEntityTooLarge {
			t.Fatalf("body over request_body max_size (chunked %v): %d, want 413", chunked, s)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("backend hits %d, want 1", hits.Load())
	}
}

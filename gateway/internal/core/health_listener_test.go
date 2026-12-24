//go:build !release

package core_test

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

func TestHealthHandlerReflectsReadinessAndDoesNotExposeMetrics(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	handler := h.Gateway.HealthHandler()

	// Ready state: /health, /readyz and /healthz all return 200 ok.
	for _, path := range []string{"/health", "/readyz", "/healthz"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s while ready: status %d, want 200", path, rec.Code)
		}
		if strings.TrimSpace(rec.Body.String()) != "ok" {
			t.Fatalf("GET %s while ready: body %q, want ok", path, rec.Body.String())
		}
	}

	// Never expose Prometheus metrics or unknown paths on the LB health listener.
	for _, path := range []string{"/metrics", "/", "/api/v0/status"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s on health listener: status %d, want 404", path, rec.Code)
		}
	}

	// Not-ready state (e.g. drain or clock skew): /health and /readyz return 503,
	// while /healthz (process liveness) remains 200.
	apptest.GateOf(h.Gateway).SetReady(false)
	for _, path := range []string{"/health", "/readyz"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s while not ready: status %d, want 503", path, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz while not ready: status %d, want 200", rec.Code)
	}
}

// proxyV2 is a PROXY protocol version 2 header: command PROXY, TCP over IPv4,
// 198.51.100.7:40000 to 203.0.113.1:443.
var proxyV2 = []byte{
	0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, // signature
	0x21, 0x11, 0x00, 0x0c, // version 2 PROXY, TCP4, 12 bytes of addresses
	198, 51, 100, 7, 203, 0, 113, 1, 0x9c, 0x40, 0x01, 0xbb,
}

// A balancer that sends the PROXY protocol to its targets sends the header on
// its health check as well. The listener of listen.health answers such a
// check like one without a header (seen at a Hetzner load balancer, where the
// plain listener answered 400).
func TestHealthListenerTakesAProxyHeader(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h.Gateway.HealthHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(core.HealthListener(ln)) }()
	t.Cleanup(func() { _ = srv.Close() })

	ask := func(t *testing.T, prefix []byte, path string) (int, string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(append(append([]byte{}, prefix...), []byte("GET "+path+" HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n")...)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("no HTTP answer: %v", err)
		}
		defer resp.Body.Close()
		b := make([]byte, 64)
		n, _ := resp.Body.Read(b)
		return resp.StatusCode, strings.TrimSpace(string(b[:n]))
	}

	headers := []struct {
		name   string
		prefix []byte
	}{
		{"no header", nil},
		{"version 1", []byte("PROXY TCP4 198.51.100.7 203.0.113.1 40000 443\r\n")},
		{"version 1 unknown", []byte("PROXY UNKNOWN\r\n")},
		{"version 2", proxyV2},
	}
	for _, hd := range headers {
		t.Run(hd.name, func(t *testing.T) {
			apptest.GateOf(h.Gateway).SetReady(true)
			for _, path := range []string{"/readyz", "/health", "/healthz"} {
				if code, body := ask(t, hd.prefix, path); code != http.StatusOK || body != "ok" {
					t.Fatalf("GET %s while ready: %d %q, want 200 ok", path, code, body)
				}
			}
			// The header opens no other path.
			if code, _ := ask(t, hd.prefix, "/metrics"); code != http.StatusNotFound {
				t.Fatalf("GET /metrics: %d, want 404", code)
			}
			apptest.GateOf(h.Gateway).SetReady(false)
			if code, _ := ask(t, hd.prefix, "/readyz"); code != http.StatusServiceUnavailable {
				t.Fatalf("GET /readyz while not ready: %d, want 503", code)
			}
			if code, _ := ask(t, hd.prefix, "/healthz"); code != http.StatusOK {
				t.Fatalf("GET /healthz while not ready: %d, want 200", code)
			}
		})
	}
}

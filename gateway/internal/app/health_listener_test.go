//go:build !release

package app_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

func TestHealthHandlerReflectsReadinessAndDoesNotExposeMetrics(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	handler := h.App.HealthHandler()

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
	h.App.Gate.SetReady(false)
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

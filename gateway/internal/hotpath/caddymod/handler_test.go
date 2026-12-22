package caddymod

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/gateway/internal/gate"
)

// TestHandlerNeedsGateOrPlugin: a http.handlers.schild handler that is
// provisioned without a gate bound with Bind and without the schild app
// module of gateway/caddyplugin is refused.
func TestHandlerNeedsGateOrPlugin(t *testing.T) {
	prev := Bound()
	SetGate(nil)
	t.Cleanup(func() { SetGate(prev) })

	h := &Handler{}
	err := h.Provision(caddy.Context{Context: context.Background()})
	if err == nil || !strings.Contains(err.Error(), "no gate bound") {
		t.Fatalf("unbound Provision: %v", err)
	}
}

// TestHandlerProvisionUsesBoundGate: with a gate bound, Provision takes it
// (the standalone `schild` binary).
func TestHandlerProvisionUsesBoundGate(t *testing.T) {
	prev := Bound()
	g := testGate(t)
	SetGate(g)
	t.Cleanup(func() { SetGate(prev) })

	h := &Handler{Config: "/etc/schild/schild.yaml"} // the config option is ignored when bound
	if err := h.Provision(caddy.Context{Context: context.Background()}); err != nil {
		t.Fatal(err)
	}
	if got, err := h.gate(t.Context()); got != g || err != nil {
		t.Fatalf("handler gate %p, %v, want the bound gate %p", got, err, g)
	}
}

// TestHandlerWithoutGateAnswers503: when the app module gives no gate (the
// instance does not start in time), the request ends with 503 and never
// reaches the application.
func TestHandlerWithoutGateAnswers503(t *testing.T) {
	h := &Handler{source: func(context.Context) (*gate.Gate, error) { return nil, errors.New("not started") }}
	rec := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		t.Error("the request reached the application without a gate")
		return nil
	})
	if err := h.ServeHTTP(rec, httptest.NewRequest("GET", "http://a.example.test/", nil), next); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
}

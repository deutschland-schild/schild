package caddymod

import (
	"context"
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
// module of gateway/caddyplugin is refused; the Validate and Cleanup of such
// a handler (never provisioned) are no-ops, and a bound gate is left alone.
func TestHandlerNeedsGateOrPlugin(t *testing.T) {
	prev := Bound()
	SetGate(nil)
	t.Cleanup(func() { SetGate(prev) })

	h := &Handler{}
	err := h.Provision(caddy.Context{Context: context.Background()})
	if err == nil || !strings.Contains(err.Error(), "no gate bound") {
		t.Fatalf("unbound Provision: %v", err)
	}
	if err := h.Validate(); err != nil {
		t.Fatalf("Validate of a handler without gate: %v", err)
	}
	if err := h.Cleanup(); err != nil {
		t.Fatalf("Cleanup of a handler without gate: %v", err)
	}
	if Bound() != nil {
		t.Fatal("Cleanup bound a gate")
	}
}

// TestHandlerProvisionUsesBoundGate: with a gate bound, Provision takes it
// (the standalone `schild` binary), and Validate/Cleanup leave it bound.
func TestHandlerProvisionUsesBoundGate(t *testing.T) {
	prev := Bound()
	g := testGate(t)
	SetGate(g)
	t.Cleanup(func() { SetGate(prev) })

	h := &Handler{Config: "/etc/schild/schild.yaml"} // the config option is ignored when bound
	if err := h.Provision(caddy.Context{Context: context.Background()}); err != nil {
		t.Fatal(err)
	}
	if h.g != g || h.ext != nil {
		t.Fatalf("handler gate %p ext %v, want the bound gate %p", h.g, h.ext, g)
	}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := h.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if Bound() != g {
		t.Fatal("Cleanup released the bound gate")
	}
	if h.g != g {
		t.Fatal("Cleanup cleared the bound gate of the handler")
	}
}

// TestHandlerCleanupKeepsGateForInFlightRequests: Cleanup of a handler that
// held the plugin's ExternalGate releases the hold but leaves h.g in place,
// so a request still in ServeHTTP (or its panic recovery) reads a valid gate
// and the cleanup never races on it.
func TestHandlerCleanupKeepsGateForInFlightRequests(t *testing.T) {
	prev := Bound()
	t.Cleanup(func() { SetGate(prev) })
	SetGate(nil)

	g := testGate(t)
	ext := &fakeExternalGate{g: g}
	// Wire the handler as Provision does for the plugin (the fake stands in
	// for the schild app module, which is registered by caddyplugin, not
	// caddymod).
	h := &Handler{g: g, ext: ext}
	if err := h.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if !ext.released {
		t.Fatal("Cleanup did not release the hold")
	}
	if h.g != g {
		t.Fatal("Cleanup cleared the handler's gate")
	}
	// A request after Cleanup still reaches the gate (no nil dereference).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://a.example.test/safe", nil)
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	if err := h.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("request after Cleanup: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("request after Cleanup: %d, want 200", rec.Code)
	}
}

// fakeExternalGate is an ExternalGate whose Release counts.
type fakeExternalGate struct {
	g        *gate.Gate
	released bool
}

func (f *fakeExternalGate) Gate() (*gate.Gate, error) { return f.g, nil }
func (f *fakeExternalGate) Validate() error           { return nil }
func (f *fakeExternalGate) Release() error {
	f.released = true
	return nil
}

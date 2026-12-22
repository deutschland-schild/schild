package caddymod

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	if got := h.gate(t.Context()); got != g {
		t.Fatalf("handler gate %p, want the bound gate %p", got, g)
	}
}

// TestHandlerWithoutGateAnswers503: when the gateway of the app module did
// not start, or does not start in time, the request ends with 503 and never
// reaches the application.
func TestHandlerWithoutGateAnswers503(t *testing.T) {
	defer func(d time.Duration) { startWait = d }(startWait)
	startWait = 10 * time.Millisecond
	failed := make(chan struct{})
	close(failed)
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		t.Error("the request reached the application without a gate")
		return nil
	})
	for name, started := range map[string]chan struct{}{"failed": failed, "too late": make(chan struct{})} {
		h := &Handler{gateway: &Gateway{Started: started}}
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, httptest.NewRequest("GET", "http://a.example.test/", nil), next); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: status %d, want 503", name, rec.Code)
		}
	}
}

// TestRequestWaitsForTheStart: a request that comes before the gateway gets
// its gate once it has started.
func TestRequestWaitsForTheStart(t *testing.T) {
	gw := &Gateway{Started: make(chan struct{})}
	want := new(gate.Gate)
	go func() {
		time.Sleep(20 * time.Millisecond)
		gw.Gate = want
		close(gw.Started)
	}()
	if got := (&Handler{gateway: gw}).gate(t.Context()); got != want {
		t.Fatalf("gate %p, want %p", got, want)
	}
}

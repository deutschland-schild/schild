package caddymodule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_path"
)

// TestHandlerNeedsPlugin: in a Caddy without the app module schild of
// gateway/caddyplugin the directive is refused.
func TestHandlerNeedsPlugin(t *testing.T) {
	h := &Handler{}
	err := h.Provision(caddy.Context{Context: context.Background()})
	if err == nil || !strings.Contains(err.Error(), "no app module schild") {
		t.Fatalf("Provision without the module: %v", err)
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
		h := &Handler{gateway: &gateway_of_config.Gateway{Started: started}}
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
	gw := &gateway_of_config.Gateway{Started: make(chan struct{})}
	want := new(request_path.Gate)
	go func() {
		time.Sleep(20 * time.Millisecond)
		gw.HotPath = impl.NewHotPathService(config.HotPathConfig{}, &impl.HotPathState{Gate: want}, nil)
		close(gw.Started)
	}()
	if got := gateOf(t.Context(), gw); got != want {
		t.Fatalf("gate %p, want %p", got, want)
	}
}

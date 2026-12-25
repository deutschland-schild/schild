package sink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl/export_record"
)

func TestOTLPSinkRefusesRedirect(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	sink, err := NewOTLPSink(config.OTLPConfig{
		Enabled:   true,
		Endpoint:  redirector.URL + "/v1/logs",
		Headers:   map[string]string{"X-Api-Key": "super-secret"},
		TimeoutMS: 2000,
	}, "gw-1")
	if err != nil {
		t.Fatalf("NewOTLPSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	_, err = sink.Send(context.Background(), []export_record.ExportRecord{{
		Time:         time.Now().UTC().Format(time.RFC3339Nano),
		TimeUnixNano: time.Now().UTC().UnixNano(),
		Node:         "gw-1",
		Stream:       export_record.StreamEvent,
		Type:         "schild.request.blocked.v1",
		Summary:      "blocked",
	}})
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("Send err = %v, want HTTP 307 error", err)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests, want 0", got)
	}
}

func TestOTLPSeverity(t *testing.T) {
	for outcome, want := range map[string]string{
		"blocked": "WARN", "block": "WARN", "blocked_waf": "WARN", "rate_limited": "WARN",
		"passed": "INFO", "observe": "INFO", "would_block": "INFO", "": "INFO",
	} {
		if _, got := otlpSeverity(outcome); got != want {
			t.Errorf("%q: %s, want %s", outcome, got, want)
		}
	}
}

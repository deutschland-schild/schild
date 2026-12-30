package sink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/feature/export/internal/export_record"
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
		Enabled:  true,
		Endpoint: redirector.URL + "/v1/logs",
		Headers:  map[string]string{"X-Api-Key": "super-secret"},
		Timeout:  caddy.Duration(2 * time.Second),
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
		"passed": "INFO", "detect": "INFO", "would_block": "INFO", "": "INFO",
	} {
		if _, got := otlpSeverity(outcome); got != want {
			t.Errorf("%q: %s, want %s", outcome, got, want)
		}
	}
}

// TestOTLPCountsRejectedRecords: a server can answer 200 and still reject records.
func TestOTLPCountsRejectedRecords(t *testing.T) {
	for answer, want := range map[string]struct {
		sent int
		err  bool
	}{
		`{"partialSuccess": {"rejectedLogRecords": "2", "errorMessage": "too old"}}`: {1, true},
		`{"partialSuccess": {"rejectedLogRecords": 2}}`:                              {1, true},
		`{"partialSuccess": {"rejectedLogRecords": "9"}}`:                            {0, true},
		`{"partialSuccess": {"errorMessage": "only a warning"}}`:                     {3, false},
		`{}`: {3, false},
		``:   {3, false},
		`ok`: {3, false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(answer)) }))
		s, err := NewOTLPSink(config.OTLPConfig{Endpoint: server.URL, Timeout: caddy.Duration(2 * time.Second)}, "gw-1")
		if err != nil {
			t.Fatal(err)
		}
		sent, err := s.Send(t.Context(), make([]export_record.ExportRecord, 3))
		if sent != want.sent || (err != nil) != want.err {
			t.Errorf("%s: %d sent, %v", answer, sent, err)
		}
		server.Close()
	}
}

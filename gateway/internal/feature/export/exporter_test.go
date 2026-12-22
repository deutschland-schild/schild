package export

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

func TestFormatIP(t *testing.T) {
	cases := []struct {
		raw, mode, want string
	}{
		{"203.0.113.42", config.ExportIPTruncated, "203.0.113.0/24"},
		{"2001:db8:1:2:3::4", config.ExportIPTruncated, "2001:db8:1::/48"},
		{"::ffff:203.0.113.42", config.ExportIPTruncated, "203.0.113.0/24"},
		{"203.0.113.42", config.ExportIPFull, "203.0.113.42"},
		{"203.0.113.42", config.ExportIPNone, ""},
		{"", config.ExportIPFull, ""},
	}
	for _, tc := range cases {
		if got := FormatIP(tc.raw, tc.mode); got != tc.want {
			t.Errorf("FormatIP(%q, %q) = %q, want %q", tc.raw, tc.mode, got, tc.want)
		}
	}
}

func TestShortEventType(t *testing.T) {
	cases := map[string]string{
		"schild.request.blocked.v1":     "request.blocked",
		"schild.behaviour.triggered.v1": "behaviour.triggered",
		"schild.ratelimit.exceeded.v1":  "ratelimit.exceeded",
		"custom.event":                  "custom.event",
		"":                              "unknown",
	}
	for in, want := range cases {
		if got := ShortEventType(in); got != want {
			t.Errorf("ShortEventType(%q) = %q, want %q", in, got, want)
		}
	}
}

func attrMap(attrs []otlpKeyValue) map[string]string {
	out := make(map[string]string, len(attrs))
	for _, a := range attrs {
		if a.Value.StringValue != nil {
			out[a.Key] = *a.Value.StringValue
		} else if a.Value.IntValue != nil {
			out[a.Key] = *a.Value.IntValue
		}
	}
	return out
}

func TestOTLPSink(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "otlp.token")
	if err := os.WriteFile(tokFile, []byte("secret-otlp-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var gotAuth, gotEncoding, gotContentType, gotAccount string
	var gotReqs []otlpExportLogsRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuth = r.Header.Get("Authorization")
		gotEncoding = r.Header.Get("Content-Encoding")
		gotContentType = r.Header.Get("Content-Type")
		gotAccount = r.Header.Get("AccountID")

		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer gz.Close()
		var payload otlpExportLogsRequest
		if err := json.NewDecoder(gz).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotReqs = append(gotReqs, payload)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	on := true
	cfg := config.Export{
		Streams:         config.ExportStreams{Events: &on, Requests: true},
		IPMode:          config.ExportIPTruncated,
		QueueSize:       64,
		BatchSize:       10,
		FlushIntervalMS: 100,
		OTLP: config.OTLPExport{
			Enabled:            true,
			Endpoint:           srv.URL + "/insert/opentelemetry/v1/logs",
			BearerTokenFile:    tokFile,
			Headers:            map[string]string{"AccountID": "42"},
			TimeoutMS:          2000,
			ResourceAttributes: map[string]string{"deployment.environment": "prod"},
		},
	}
	m := metrics.New()
	d, err := New(cfg, "gw-1", m, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)

	d.EmitEvents([]*store.EventRow{{
		ID:      "ev-1",
		Time:    time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
		Type:    "schild.request.blocked.v1",
		IP:      "203.0.113.42",
		Country: "DE",
		Method:  "POST",
		Host:    "shop.example",
		Site:    "shop.example",
		Path:    "/login",
		Status:  403,
		Score:   10,
		Outcome: "blocked_waf",
		Rules:   []string{"942100"},
		Summary: "SQLi blocked",
	}})
	d.EmitRequest(&reqring.Entry{
		T:       time.Date(2026, 12, 17, 12, 0, 1, 0, time.UTC).UnixMilli(),
		Client:  netip.MustParseAddr("198.51.100.7"),
		Site:    "shop.example",
		Host:    "shop.example",
		RawPath: "/index.html",
		Status:  200,
		Method:  0,
		Outcome: 0,
	})

	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer scancel()
	d.Close(sctx)

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer secret-otlp-token" {
		t.Fatalf("Authorization = %q, want Bearer token", gotAuth)
	}
	if gotEncoding != "gzip" || gotContentType != "application/json" {
		t.Fatalf("encoding=%q content-type=%q", gotEncoding, gotContentType)
	}
	if gotAccount != "42" {
		t.Fatalf("AccountID header = %q, want 42", gotAccount)
	}

	var allRecords []otlpLogRecord
	var resAttrs map[string]string
	for _, req := range gotReqs {
		for _, rl := range req.ResourceLogs {
			resAttrs = attrMap(rl.Resource.Attributes)
			for _, sl := range rl.ScopeLogs {
				allRecords = append(allRecords, sl.LogRecords...)
			}
		}
	}
	if resAttrs["service.name"] != "schild-gateway" || resAttrs["host.name"] != "gw-1" || resAttrs["deployment.environment"] != "prod" {
		t.Fatalf("resource attributes = %v", resAttrs)
	}
	if len(allRecords) != 2 {
		t.Fatalf("got %d logRecords, want 2", len(allRecords))
	}
	evAttrs := attrMap(allRecords[0].Attributes)
	if allRecords[0].SeverityText != "WARN" || evAttrs["client.address"] != "203.0.113.0/24" || evAttrs["schild.waf.rules"] != "942100" {
		t.Fatalf("event record = %+v attrs=%v", allRecords[0], evAttrs)
	}
	reqAttrs := attrMap(allRecords[1].Attributes)
	if allRecords[1].SeverityText != "INFO" || reqAttrs["schild.stream"] != StreamRequest || reqAttrs["client.address"] != "198.51.100.0/24" {
		t.Fatalf("request record = %+v attrs=%v", allRecords[1], reqAttrs)
	}
	if sent := testutil.ToFloat64(m.ExportSent.WithLabelValues("otlp")); sent != 2 {
		t.Fatalf("schild_export_sent_total = %v, want 2", sent)
	}
}

type blockingSink struct {
	name  string
	block chan struct{}
	mu    sync.Mutex
	sent  int
}

func (b *blockingSink) Name() string { return b.name }
func (b *blockingSink) Send(ctx context.Context, batch []Record) error {
	select {
	case <-b.block:
	case <-ctx.Done():
		return ctx.Err()
	}
	b.mu.Lock()
	b.sent += len(batch)
	b.mu.Unlock()
	return nil
}
func (b *blockingSink) Close() error { return nil }

func TestDispatcherNonBlockingOverflow(t *testing.T) {
	on := true
	cfg := config.Export{
		Streams:         config.ExportStreams{Events: &on},
		IPMode:          config.ExportIPNone,
		QueueSize:       4,
		BatchSize:       2,
		FlushIntervalMS: 100,
	}
	m := metrics.New()
	bs := &blockingSink{name: "slow", block: make(chan struct{})}
	d := NewWithSinks(cfg, "gw-1", m, nil, bs)
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)

	start := time.Now()
	for i := 0; i < 100; i++ {
		d.EmitEvents([]*store.EventRow{{
			ID:      "ev",
			Time:    time.Now(),
			Type:    "schild.request.blocked.v1",
			Outcome: "blocked_waf",
		}})
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("EmitEvents blocked for %v", elapsed)
	}

	close(bs.block)
	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer scancel()
	d.Close(sctx)

	dropped := testutil.ToFloat64(m.ExportDropped.WithLabelValues("slow"))
	if dropped == 0 {
		t.Fatal("expected overflow drops when sink is blocked, got 0")
	}
}

func TestOTLPErrorStatusCountsErrorAndDrop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	on := true
	cfg := config.Export{
		Streams:         config.ExportStreams{Events: &on},
		IPMode:          config.ExportIPNone,
		QueueSize:       16,
		BatchSize:       10,
		FlushIntervalMS: 100,
		OTLP: config.OTLPExport{
			Enabled:   true,
			Endpoint:  srv.URL + "/v1/logs",
			TimeoutMS: 2000,
		},
	}
	m := metrics.New()
	d, err := New(cfg, "gw-1", m, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	d.EmitEvents([]*store.EventRow{{ID: "1", Time: time.Now(), Type: "schild.request.blocked.v1"}})
	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer scancel()
	d.Close(sctx)

	if errs := testutil.ToFloat64(m.ExportErrors.WithLabelValues("otlp")); errs < 1 {
		t.Fatalf("schild_export_errors_total = %v, want >= 1", errs)
	}
	if dropped := testutil.ToFloat64(m.ExportDropped.WithLabelValues("otlp")); dropped != 1 {
		t.Fatalf("schild_export_dropped_total = %v, want 1", dropped)
	}
}

func TestFromRequestEntryRedactsPathAndNormalizesHost(t *testing.T) {
	jwt := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "testonlysig123"}, ".")
	token := strings.Repeat("9f8e7d6c", 5)
	e := &reqring.Entry{
		T:       time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC).UnixMilli(),
		Site:    "shop",
		Host:    "  Shop.Example.COM. ",
		RawPath: "/users/alice@example.com/reset/" + token + "/jwt/" + jwt + "/orders/12345",
		UA:      strings.Repeat("x", 1500),
		Method:  0,
		Status:  200,
		Client:  netip.MustParseAddr("203.0.113.42"),
	}
	rec := FromRequestEntry("gw-1", config.ExportIPTruncated, e)
	if rec.Host != "shop.example.com" {
		t.Errorf("Host = %q, want %q", rec.Host, "shop.example.com")
	}
	for _, secret := range []string{"alice@example.com", token, jwt} {
		if strings.Contains(rec.Path, secret) {
			t.Errorf("Path leaked secret %q: %q", secret, rec.Path)
		}
		if strings.Contains(rec.Summary, secret) {
			t.Errorf("Summary leaked secret %q: %q", secret, rec.Summary)
		}
	}
	if !strings.Contains(rec.Path, "/orders/12345") {
		t.Errorf("Path lost normal segments: %q", rec.Path)
	}
	if len(rec.UA) != 1024 {
		t.Errorf("len(UA) = %d, want 1024", len(rec.UA))
	}
}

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

	sink, err := NewOTLPSink(config.OTLPExport{
		Enabled:   true,
		Endpoint:  redirector.URL + "/v1/logs",
		Headers:   map[string]string{"X-Api-Key": "super-secret"},
		TimeoutMS: 2000,
	}, "gw-1")
	if err != nil {
		t.Fatalf("NewOTLPSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	err = sink.Send(context.Background(), []Record{{
		Time:         time.Now().UTC().Format(time.RFC3339Nano),
		TimeUnixNano: time.Now().UTC().UnixNano(),
		Node:         "gw-1",
		Stream:       StreamEvent,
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

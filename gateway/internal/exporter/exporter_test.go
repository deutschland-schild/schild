package exporter

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/store"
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
		"schild.request.blocked.v1":      "request.blocked",
		"schild.behaviour.triggered.v1":  "behaviour.triggered",
		"schild.ratelimit.exceeded.v1":   "ratelimit.exceeded",
		"custom.event":                   "custom.event",
		"":                               "unknown",
	}
	for in, want := range cases {
		if got := ShortEventType(in); got != want {
			t.Errorf("ShortEventType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVictoriaLogsSink(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "vlogs.token")
	if err := os.WriteFile(tokFile, []byte("secret-vlogs-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var gotAuth, gotEncoding, gotQuery string
	var gotLines []map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuth = r.Header.Get("Authorization")
		gotEncoding = r.Header.Get("Content-Encoding")
		gotQuery = r.URL.RawQuery

		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer gz.Close()
		sc := bufio.NewScanner(gz)
		for sc.Scan() {
			var obj map[string]any
			if err := json.Unmarshal(sc.Bytes(), &obj); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			gotLines = append(gotLines, obj)
		}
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
		VictoriaLogs: config.VictoriaLogsExport{
			Enabled:         true,
			URL:             srv.URL + "/insert/jsonline",
			BearerTokenFile: tokFile,
			TimeoutMS:       2000,
			StreamFields:    []string{"node", "site", "stream", "type"},
			ExtraFields:     map[string]string{"env": "prod"},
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
	if gotAuth != "Bearer secret-vlogs-token" {
		t.Fatalf("Authorization = %q, want Bearer token", gotAuth)
	}
	if gotEncoding != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", gotEncoding)
	}
	if gotQuery == "" {
		t.Fatal("expected VictoriaLogs query parameters (_stream_fields, _time_field, _msg_field)")
	}
	if len(gotLines) != 2 {
		t.Fatalf("got %d lines, want 2", len(gotLines))
	}
	if gotLines[0]["ip"] != "203.0.113.0/24" {
		t.Fatalf("event ip = %v, want 203.0.113.0/24", gotLines[0]["ip"])
	}
	if gotLines[0]["env"] != "prod" {
		t.Fatalf("extra field env = %v, want prod", gotLines[0]["env"])
	}
	if gotLines[1]["stream"] != StreamRequest || gotLines[1]["ip"] != "198.51.100.0/24" {
		t.Fatalf("request line = %+v", gotLines[1])
	}
	if sent := testutil.ToFloat64(m.ExportSent.WithLabelValues("victorialogs")); sent != 2 {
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

func TestVictoriaLogsErrorStatusCountsErrorAndDrop(t *testing.T) {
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
		VictoriaLogs: config.VictoriaLogsExport{
			Enabled:   true,
			URL:       srv.URL + "/insert/jsonline",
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

	if errs := testutil.ToFloat64(m.ExportErrors.WithLabelValues("victorialogs")); errs < 1 {
		t.Fatalf("schild_export_errors_total = %v, want >= 1", errs)
	}
	if dropped := testutil.ToFloat64(m.ExportDropped.WithLabelValues("victorialogs")); dropped != 1 {
		t.Fatalf("schild_export_dropped_total = %v, want 1", dropped)
	}
}

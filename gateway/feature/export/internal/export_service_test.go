package internal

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
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/feature/export/internal/export_record"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	metrics_config "github.com/deutschland-schild/schild/gateway/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/feature/metrics/metricstest"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
)

// The payload as a collector reads it, written down once more, so that a changed
// field name is noticed.
type (
	otlpExportLogsRequest struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes []otlpKeyValue `json:"attributes"`
			} `json:"resource"`
			ScopeLogs []struct {
				LogRecords []otlpLogRecord `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	otlpLogRecord struct {
		SeverityText string         `json:"severityText"`
		Attributes   []otlpKeyValue `json:"attributes"`
	}
	otlpKeyValue struct {
		Key   string `json:"key"`
		Value struct {
			StringValue *string `json:"stringValue"`
			IntValue    *string `json:"intValue"`
		} `json:"value"`
	}
)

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
	cfg := config.ExportConfig{
		Streams:       config.StreamsConfig{Events: &on, Requests: true},
		IPMode:        config.IPTruncated,
		QueueSize:     64,
		BatchSize:     10,
		FlushInterval: caddy.Duration(100 * time.Millisecond),
		OTLP: config.OTLPConfig{
			Enabled:            true,
			Endpoint:           srv.URL + "/insert/opentelemetry/v1/logs",
			BearerTokenFile:    tokFile,
			Headers:            map[string]string{"AccountID": "42"},
			Timeout:            caddy.Duration(2 * time.Second),
			ResourceAttributes: map[string]string{"deployment.environment": "prod"},
		},
	}
	d, err := NewExportService(cfg, "gw-1", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	m := connectToMetrics(t, d)
	d.Start()

	d.OnEventsStored([]*stored_events.EventRow{{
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
		Outcome: "blocked",
		Rules:   []string{"942100"},
		Summary: "SQLi blocked",
	}})
	d.OnRequestServed(monitoring.ServedRequest{
		Time:    time.Date(2026, 12, 17, 12, 0, 1, 0, time.UTC),
		Client:  netip.MustParseAddr("198.51.100.7"),
		Site:    "shop.example",
		Host:    "shop.example",
		RawPath: "/index.html",
		Status:  200,
		Method:  "GET",
		Outcome: "passed",
	})

	sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer scancel()
	d.drainQueuesAndClose(sctx)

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
	if allRecords[1].SeverityText != "INFO" || reqAttrs["schild.stream"] != export_record.StreamRequest || reqAttrs["client.address"] != "198.51.100.0/24" {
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

func (b *blockingSink) Name() string            { return b.name }
func (b *blockingSink) Connect(context.Context) {}
func (b *blockingSink) Send(ctx context.Context, batch []export_record.ExportRecord) (int, error) {
	select {
	case <-b.block:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	b.mu.Lock()
	b.sent += len(batch)
	b.mu.Unlock()
	return len(batch), nil
}
func (b *blockingSink) Close() error { return nil }

func TestExporterNonBlockingOverflow(t *testing.T) {
	on := true
	cfg := config.ExportConfig{
		Streams:       config.StreamsConfig{Events: &on},
		IPMode:        config.IPNone,
		QueueSize:     4,
		BatchSize:     2,
		FlushInterval: caddy.Duration(100 * time.Millisecond),
	}
	m := metrics.NewMetrics()
	bs := &blockingSink{name: "slow", block: make(chan struct{})}
	d := newExportServiceWithSinks(cfg, "gw-1", m, nil, bs)
	d.Start()

	start := time.Now()
	for i := 0; i < 100; i++ {
		d.OnEventsStored([]*stored_events.EventRow{{
			ID:      "ev",
			Time:    time.Now(),
			Type:    "schild.request.blocked.v1",
			Outcome: "blocked",
		}})
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("OnEventsStored blocked for %v", elapsed)
	}

	close(bs.block)
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer scancel()
	d.drainQueuesAndClose(sctx)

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
	cfg := config.ExportConfig{
		Streams:       config.StreamsConfig{Events: &on},
		IPMode:        config.IPNone,
		QueueSize:     16,
		BatchSize:     10,
		FlushInterval: caddy.Duration(100 * time.Millisecond),
		OTLP: config.OTLPConfig{
			Enabled:  true,
			Endpoint: srv.URL + "/v1/logs",
			Timeout:  caddy.Duration(2 * time.Second),
		},
	}
	d, err := NewExportService(cfg, "gw-1", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	m := connectToMetrics(t, d)
	d.Start()
	d.OnEventsStored([]*stored_events.EventRow{{ID: "1", Time: time.Now(), Type: "schild.request.blocked.v1"}})
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer scancel()
	d.drainQueuesAndClose(sctx)

	if errs := testutil.ToFloat64(m.ExportErrors.WithLabelValues("otlp")); errs < 1 {
		t.Fatalf("schild_export_errors_total = %v, want >= 1", errs)
	}
	if dropped := testutil.ToFloat64(m.ExportDropped.WithLabelValues("otlp")); dropped != 1 {
		t.Fatalf("schild_export_dropped_total = %v, want 1", dropped)
	}
}

// closingSink is a blockingSink that says when it is closed.
type closingSink struct {
	blockingSink
	closed chan struct{}
}

func (c *closingSink) Close() error { close(c.closed); return nil }

// namedSink is a blockingSink that keeps the name of the gateway.
type namedSink struct {
	blockingSink
	gateway string
}

func (n *namedSink) NameGateway(gatewayName string) { n.gateway = gatewayName }

// connectToMetrics gives e the counters of a gateway, and returns them.
func connectToMetrics(t *testing.T, e *ExportService) *metrics.Metrics {
	t.Helper()
	counters := metricstest.NewMetricsService(metrics_config.MetricsConfig{}, modules.SchildCore{}, metricstest.NewMetricsState())
	if err := e.Connect(modules.BuiltModules{e, counters}); err != nil {
		t.Fatal(err)
	}
	return counters.Metrics()
}

// TestCloseGivesUpOnASlowSink: drainQueuesAndClose returns when its time is over. What was not
// sent is counted as dropped, and the worker ends and closes its sink.
func TestCloseGivesUpOnASlowSink(t *testing.T) {
	m := metrics.NewMetrics()
	slowSink := &closingSink{blockingSink: blockingSink{name: "slow", block: make(chan struct{})}, closed: make(chan struct{})}
	d := newExportServiceWithSinks(config.ExportConfig{QueueSize: 100, BatchSize: 2}, "gw-1", m, nil, slowSink)
	d.Start()
	for range 9 {
		d.OnEventsStored([]*stored_events.EventRow{{ID: "ev", Time: time.Now(), Type: "schild.request.blocked.v1"}})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	d.drainQueuesAndClose(ctx)
	select {
	case <-slowSink.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker still runs after Close gave up")
	}
	if n := testutil.ToFloat64(m.ExportDropped.WithLabelValues("slow")); n != 9 {
		t.Errorf("%v records counted as dropped, want 9", n)
	}
}

// TestNoSinkDoesNothing: a config without a target takes nothing.
func TestNoSinkDoesNothing(t *testing.T) {
	d, err := NewExportService(config.ExportConfig{Streams: config.StreamsConfig{Requests: true}}, "gw-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.ObservesRequests() {
		t.Error("requests are wanted without a target")
	}
	d.Start()
	d.OnEventsStored([]*stored_events.EventRow{{ID: "ev"}})
	d.Stop()
}

// In a group the records, and the sinks that say who sends, name the node and not
// node_name, which several gateways may have in common.
func TestExportNamesTheNodeOfAGroup(t *testing.T) {
	for want, who := range map[string]cluster.Identity{
		"gw-1":               {},
		"web-2.0123456789ab": {Name: "web-2", NodeID: "n-0123456789abcdef0123456789abcdef"},
	} {
		named := &namedSink{}
		e := newExportServiceWithSinks(config.ExportConfig{}, "gw-1", nil, nil, named)
		if err := test_config.Load(t, e, test_config.Group(who)); err != nil {
			t.Fatal(err)
		}
		if e.gatewayName != want || named.gateway != want {
			t.Errorf("records of %q, sink of %q, want %q", e.gatewayName, named.gateway, want)
		}
	}
}

// TestStopWithoutStartCountsWhatIsLost: records may be queued before Start. When it never comes,
// they count as dropped.
func TestStopWithoutStartCountsWhatIsLost(t *testing.T) {
	m := metrics.NewMetrics()
	s := &closingSink{blockingSink: blockingSink{name: "unused"}, closed: make(chan struct{})}
	e := newExportServiceWithSinks(config.ExportConfig{}, "gw-1", m, nil, s)
	for range 3 {
		e.OnEventsStored([]*stored_events.EventRow{{ID: "ev", Time: time.Now(), Type: "schild.request.blocked.v1"}})
	}
	e.Stop()
	e.Start() // too late, it does nothing
	if n := testutil.ToFloat64(m.ExportDropped.WithLabelValues("unused")); n != 3 {
		t.Errorf("%v records counted as dropped, want 3", n)
	}
	select {
	case <-s.closed:
	default:
		t.Error("the sink is still open")
	}
}

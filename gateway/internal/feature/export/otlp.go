package export

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
)

// otlpSink pushes gzip-compressed OpenTelemetry OTLP/HTTP JSON log batches
// (ExportLogsServiceRequest) using Go's standard library only. Works natively
// with VictoriaLogs (/insert/opentelemetry/v1/logs), Grafana Loki (/otlp/v1/logs),
// and the OpenTelemetry Collector (/v1/logs).
type otlpSink struct {
	// dependencies
	endpoint           string
	node               string
	basicUser          string
	headers            map[string]string
	resourceAttributes map[string]string

	// instantiated
	bearerToken string // from its file, as basicPass
	basicPass   string
	client      *http.Client
}

type otlpExportLogsRequest struct {
	ResourceLogs []otlpResourceLogs `json:"resourceLogs"`
}

type otlpResourceLogs struct {
	Resource  otlpResource    `json:"resource"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScopeLogs struct {
	Scope      otlpScope       `json:"scope"`
	LogRecords []otlpLogRecord `json:"logRecords"`
}

type otlpScope struct {
	Name string `json:"name"`
}

type otlpLogRecord struct {
	TimeUnixNano   string         `json:"timeUnixNano"`
	SeverityNumber int            `json:"severityNumber"`
	SeverityText   string         `json:"severityText"`
	Body           otlpAnyValue   `json:"body"`
	Attributes     []otlpKeyValue `json:"attributes"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
}

// newOTLPSink validates file-based credentials and builds the OTLP/HTTP sink.
func newOTLPSink(cfg config.OTLPExport, node string) (*otlpSink, error) {
	s := &otlpSink{
		endpoint: cfg.Endpoint,
		node:     node,
		client: &http.Client{
			Timeout: cfg.Timeout(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if len(cfg.Headers) > 0 {
		s.headers = make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			s.headers[k] = v
		}
	}
	if len(cfg.ResourceAttributes) > 0 {
		s.resourceAttributes = make(map[string]string, len(cfg.ResourceAttributes))
		for k, v := range cfg.ResourceAttributes {
			s.resourceAttributes[k] = v
		}
	}
	if cfg.BearerTokenFile != "" {
		tok, err := readSecretFile(cfg.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("bearer_token_file: %w", err)
		}
		s.bearerToken = tok
	}
	if cfg.BasicAuth.Username != "" {
		pass, err := readSecretFile(cfg.BasicAuth.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("basic_auth.password_file: %w", err)
		}
		s.basicUser = cfg.BasicAuth.Username
		s.basicPass = pass
	}
	return s, nil
}

// Name names the target in the log and the metrics.
func (s *otlpSink) Name() string { return "otlp" }

func (s *otlpSink) buildPayload(batch []record) otlpExportLogsRequest {
	resAttrs := []otlpKeyValue{
		otlpStr("service.name", "schild-gateway"),
		otlpStr("host.name", s.node),
	}
	if len(s.resourceAttributes) > 0 {
		keys := make([]string, 0, len(s.resourceAttributes))
		for k := range s.resourceAttributes {
			if k == "service.name" || k == "host.name" {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			resAttrs = append(resAttrs, otlpStr(k, s.resourceAttributes[k]))
		}
	}

	records := make([]otlpLogRecord, 0, len(batch))
	for _, rec := range batch {
		attrs := make([]otlpKeyValue, 0, 14)
		attrs = append(attrs,
			otlpStr("schild.stream", rec.Stream),
			otlpStr("schild.type", rec.Type),
		)
		if rec.Site != "" {
			attrs = append(attrs, otlpStr("schild.site", rec.Site))
		}
		if rec.ID != "" {
			attrs = append(attrs, otlpStr("schild.id", rec.ID))
		}
		if rec.Outcome != "" {
			attrs = append(attrs, otlpStr("schild.outcome", rec.Outcome))
		}
		if rec.IP != "" {
			attrs = append(attrs, otlpStr("client.address", rec.IP))
		}
		if rec.Country != "" {
			attrs = append(attrs, otlpStr("client.geo.country", rec.Country))
		}
		if rec.ASN != 0 {
			attrs = append(attrs, otlpInt("client.asn", int64(rec.ASN)))
		}
		if rec.Method != "" {
			attrs = append(attrs, otlpStr("http.request.method", rec.Method))
		}
		if rec.Host != "" {
			attrs = append(attrs, otlpStr("server.address", rec.Host))
		}
		if rec.Path != "" {
			attrs = append(attrs, otlpStr("url.path", rec.Path))
		}
		if rec.Status != 0 {
			attrs = append(attrs, otlpInt("http.response.status_code", int64(rec.Status)))
		}
		if rec.Score != 0 {
			attrs = append(attrs, otlpInt("schild.waf.score", int64(rec.Score)))
		}
		if len(rec.Rules) > 0 {
			attrs = append(attrs, otlpStr("schild.waf.rules", strings.Join(rec.Rules, ",")))
		}
		if rec.Incident != "" {
			attrs = append(attrs, otlpStr("schild.incident", rec.Incident))
		}
		if rec.UA != "" {
			attrs = append(attrs, otlpStr("user_agent.original", rec.UA))
		}
		if rec.BytesOut != 0 {
			attrs = append(attrs, otlpInt("http.response.body.size", int64(rec.BytesOut)))
		}

		sevNum, sevText := otlpSeverity(rec.Outcome)
		bodyStr := rec.Summary
		records = append(records, otlpLogRecord{
			TimeUnixNano:   strconv.FormatInt(rec.TimeUnixNano, 10),
			SeverityNumber: sevNum,
			SeverityText:   sevText,
			Body:           otlpAnyValue{StringValue: &bodyStr},
			Attributes:     attrs,
		})
	}

	return otlpExportLogsRequest{
		ResourceLogs: []otlpResourceLogs{{
			Resource: otlpResource{Attributes: resAttrs},
			ScopeLogs: []otlpScopeLogs{{
				Scope:      otlpScope{Name: "schild.exporter"},
				LogRecords: records,
			}},
		}},
	}
}

// Connect has nothing to do: each batch is an HTTP request of its own.
func (s *otlpSink) Connect() {}

// Send encodes batch as gzip-compressed OTLP/HTTP JSON and POSTs it to endpoint.
func (s *otlpSink) Send(ctx context.Context, batch []record) (sent int, err error) {
	raw, err := json.Marshal(s.buildPayload(batch))
	if err != nil {
		return 0, err
	}
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, &body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	if s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
	} else if s.basicUser != "" {
		req.SetBasicAuth(s.basicUser, s.basicPass)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return 0, fmt.Errorf("otlp HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return len(batch), nil
}

// Close gives the idle connections back.
func (s *otlpSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}

func otlpStr(k, v string) otlpKeyValue {
	return otlpKeyValue{Key: k, Value: otlpAnyValue{StringValue: &v}}
}

func otlpInt(k string, v int64) otlpKeyValue {
	s := strconv.FormatInt(v, 10)
	return otlpKeyValue{Key: k, Value: otlpAnyValue{IntValue: &s}}
}

func otlpSeverity(outcome string) (int, string) {
	switch {
	case strings.HasPrefix(outcome, "blocked_"),
		outcome == "rate_limited",
		outcome == "rejected_limit",
		outcome == "fail_closed":
		return 13, "WARN" // SEVERITY_NUMBER_WARN
	default:
		return 9, "INFO" // SEVERITY_NUMBER_INFO
	}
}

package sink

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/feature/export/internal/export_record"
)

// OTLPSink sends each batch as one HTTP request (OTLP logs, JSON, gzip). It works with:
//
//   - OpenTelemetry Collector (/v1/logs)
//   - Grafana Loki (/otlp/v1/logs)
//   - VictoriaLogs (/insert/opentelemetry/v1/logs)
type OTLPSink struct {
	// dependencies
	endpoint           string
	gatewayName        string
	basicAuthUsername  string
	headers            map[string]string
	resourceAttributes map[string]string

	// instantiated
	bearerToken       string // from its file, as basicAuthPassword
	basicAuthPassword string
	client            *http.Client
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

// NewOTLPSink reads the credentials from their files.
func NewOTLPSink(cfg config.OTLPConfig, gatewayName string) (*OTLPSink, error) {
	s := &OTLPSink{
		endpoint:    cfg.Endpoint,
		gatewayName: gatewayName,
		client: &http.Client{
			Timeout: time.Duration(cmp.Or(cfg.Timeout, config.DefaultTimeout)),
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
		token, err := readSecretFile(cfg.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("bearer_token_file: %w", err)
		}
		s.bearerToken = token
	}
	if cfg.BasicAuth.Username != "" {
		password, err := readSecretFile(cfg.BasicAuth.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("basic_auth.password_file: %w", err)
		}
		s.basicAuthUsername = cfg.BasicAuth.Username
		s.basicAuthPassword = password
	}
	return s, nil
}

func (s *OTLPSink) NameGateway(gatewayName string) { s.gatewayName = gatewayName }

func (s *OTLPSink) Name() string { return "otlp" }

func (s *OTLPSink) buildPayload(batch []export_record.ExportRecord) otlpExportLogsRequest {
	resourceAttributes := []otlpKeyValue{
		otlpStr("service.name", "schild-gateway"),
		otlpStr("host.name", s.gatewayName),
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
			resourceAttributes = append(resourceAttributes, otlpStr(k, s.resourceAttributes[k]))
		}
	}

	records := make([]otlpLogRecord, 0, len(batch))
	for _, record := range batch {
		attributes := make([]otlpKeyValue, 0, 14)
		attributes = append(attributes,
			otlpStr("schild.stream", record.Stream),
			otlpStr("schild.type", record.Type),
		)
		if record.Site != "" {
			attributes = append(attributes, otlpStr("schild.site", record.Site))
		}
		if record.ID != "" {
			attributes = append(attributes, otlpStr("schild.id", record.ID))
		}
		if record.Outcome != "" {
			attributes = append(attributes, otlpStr("schild.outcome", record.Outcome))
		}
		if record.IP != "" {
			attributes = append(attributes, otlpStr("client.address", record.IP))
		}
		if record.Country != "" {
			attributes = append(attributes, otlpStr("client.geo.country", record.Country))
		}
		if record.ASN != 0 {
			attributes = append(attributes, otlpInt("client.asn", int64(record.ASN)))
		}
		if record.Method != "" {
			attributes = append(attributes, otlpStr("http.request.method", record.Method))
		}
		if record.Host != "" {
			attributes = append(attributes, otlpStr("server.address", record.Host))
		}
		if record.Path != "" {
			attributes = append(attributes, otlpStr("url.path", record.Path))
		}
		if record.Status != 0 {
			attributes = append(attributes, otlpInt("http.response.status_code", int64(record.Status)))
		}
		if record.Score != 0 {
			attributes = append(attributes, otlpInt("schild.waf.score", int64(record.Score)))
		}
		if len(record.Rules) > 0 {
			attributes = append(attributes, otlpStr("schild.waf.rules", strings.Join(record.Rules, ",")))
		}
		if !record.Incident.IsZero() {
			attributes = append(attributes, otlpStr("schild.incident", record.Incident.String()))
		}
		if record.UA != "" {
			attributes = append(attributes, otlpStr("user_agent.original", record.UA))
		}
		if record.BytesOut != 0 {
			attributes = append(attributes, otlpInt("http.response.body.size", int64(record.BytesOut)))
		}

		severityNumber, severityText := otlpSeverity(record.Outcome)
		bodyStr := record.Summary
		records = append(records, otlpLogRecord{
			TimeUnixNano:   strconv.FormatInt(record.TimeUnixNano, 10),
			SeverityNumber: severityNumber,
			SeverityText:   severityText,
			Body:           otlpAnyValue{StringValue: &bodyStr},
			Attributes:     attributes,
		})
	}

	return otlpExportLogsRequest{
		ResourceLogs: []otlpResourceLogs{{
			Resource: otlpResource{Attributes: resourceAttributes},
			ScopeLogs: []otlpScopeLogs{{
				Scope:      otlpScope{Name: "schild.exporter"},
				LogRecords: records,
			}},
		}},
	}
}

// Connect has nothing to do: each batch is an HTTP request of its own.
func (s *OTLPSink) Connect(context.Context) {}

func (s *OTLPSink) Send(ctx context.Context, batch []export_record.ExportRecord) (sent int, err error) {
	raw, err := json.Marshal(s.buildPayload(batch))
	if err != nil {
		return 0, err
	}
	var body bytes.Buffer
	gzipWriter := gzip.NewWriter(&body)
	if _, err := gzipWriter.Write(raw); err != nil {
		_ = gzipWriter.Close()
		return 0, err
	}
	if err := gzipWriter.Close(); err != nil {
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
	} else if s.basicAuthUsername != "" {
		req.SetBasicAuth(s.basicAuthUsername, s.basicAuthPassword)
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
	return acceptedRecords(resp.Body, len(batch))
}

// acceptedRecords reads the answer of a server that took the request: it may still have rejected
// some of the records (partialSuccess).
func acceptedRecords(body io.Reader, sent int) (accepted int, err error) {
	var answer struct {
		PartialSuccess struct {
			RejectedLogRecords json.RawMessage `json:"rejectedLogRecords"` // "3", some servers send 3
			ErrorMessage       string          `json:"errorMessage"`
		} `json:"partialSuccess"`
	}
	// Many servers answer with nothing, or with something else than OTLP: all has arrived then.
	if json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(&answer) != nil {
		return sent, nil
	}
	rejected, err := strconv.Atoi(strings.Trim(string(answer.PartialSuccess.RejectedLogRecords), `"`))
	if err != nil || rejected <= 0 {
		return sent, nil
	}
	rejected = min(rejected, sent)
	message := []rune(answer.PartialSuccess.ErrorMessage)
	return sent - rejected, fmt.Errorf("otlp: the server rejected %d of %d records: %s", rejected, sent, string(message[:min(len(message), 256)]))
}

func (s *OTLPSink) Close() error {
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
		outcome == "blocked", outcome == "block", // events: a request, a scenario or a limit
		outcome == "rate_limited",
		outcome == "rejected_limit",
		outcome == "fail_closed":
		return 13, "WARN" // SEVERITY_NUMBER_WARN
	default:
		return 9, "INFO" // SEVERITY_NUMBER_INFO
	}
}

var (
	_ ExportSink   = (*OTLPSink)(nil)
	_ NamesGateway = (*OTLPSink)(nil)
)

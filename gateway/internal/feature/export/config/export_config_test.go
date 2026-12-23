package config

import (
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
)

// parse reads the settings as Caddy does: decode, defaults, check. The cases are YAML
// because that is easier to read.
func parse(yml string) (*ExportConfig, error) {
	j, err := contractconfig.YAMLToJSON([]byte(yml))
	if err != nil {
		return nil, err
	}
	e := new(ExportConfig)
	if err := caddy.StrictUnmarshalJSON(j, e); err != nil {
		return nil, err
	}
	e.SetDefaults()
	return e, e.Check()
}

func TestExportDefaults(t *testing.T) {
	s, err := parse("{}")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if s.Enabled() {
		t.Fatal("export should be disabled by default")
	}
	if !s.EventsEnabled() {
		t.Fatal("events stream default should be true")
	}
	if s.Streams.Requests {
		t.Fatal("requests stream default should be false")
	}
	if s.IPMode != IPTruncated {
		t.Fatalf("ip_mode = %q, want %q", s.IPMode, IPTruncated)
	}
	if s.QueueSize != DefaultQueueSize {
		t.Fatalf("queue_size = %d, want %d", s.QueueSize, DefaultQueueSize)
	}
	if s.BatchSize != DefaultBatchSize {
		t.Fatalf("batch_size = %d, want %d", s.BatchSize, DefaultBatchSize)
	}
	if s.FlushIntervalMS != defaultFlushIntervalMS {
		t.Fatalf("flush_interval_ms = %d, want %d", s.FlushIntervalMS, defaultFlushIntervalMS)
	}
	if s.NATS.SubjectPrefix != DefaultSubjectPrefix {
		t.Fatalf("nats.subject_prefix = %q, want %q", s.NATS.SubjectPrefix, DefaultSubjectPrefix)
	}
}

func TestExportValidBothSinks(t *testing.T) {
	yml := `
streams:
  events: true
  requests: true
ip_mode: full
queue_size: 4096
batch_size: 250
flush_interval_ms: 500
otlp:
  enabled: true
  endpoint: https://logs.example.internal/insert/opentelemetry/v1/logs
  bearer_token_file: /etc/schild/otlp.token
  headers:
    AccountID: "0"
    ProjectID: "0"
  timeout_ms: 3000
  resource_attributes:
    deployment.environment: prod
nats:
  enabled: true
  urls:
    - tls://nats-1.example.internal:4222
    - tls://nats-2.example.internal:4222
  subject_prefix: schild.prod
  jetstream: true
  creds_file: /etc/schild/nats.creds
  timeout_ms: 4000
`
	s, err := parse(yml)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !s.Enabled() || !s.OTLP.Enabled || !s.NATS.Enabled {
		t.Fatal("expected both sinks enabled")
	}
	if !s.Streams.Requests || !s.EventsEnabled() {
		t.Fatal("expected both streams enabled")
	}
	if s.IPMode != IPFull {
		t.Fatalf("ip_mode = %q, want full", s.IPMode)
	}
	if s.OTLP.ResourceAttributes["deployment.environment"] != "prod" {
		t.Fatalf("resource_attributes = %v", s.OTLP.ResourceAttributes)
	}
	if s.OTLP.Headers["AccountID"] != "0" {
		t.Fatalf("headers = %v", s.OTLP.Headers)
	}
}

func TestExportRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name string
		yml  string
		want string
	}{
		{
			name: "no streams enabled",
			yml: `
streams:
  events: false
  requests: false
otlp:
  enabled: true
  endpoint: https://logs.example.internal/insert/opentelemetry/v1/logs
`,
			want: "at least one stream",
		},
		{
			name: "otlp missing endpoint",
			yml: `
otlp:
  enabled: true
`,
			want: "endpoint is required",
		},
		{
			name: "otlp inline credentials",
			yml: `
otlp:
  enabled: true
  endpoint: https://user:secret@logs.example.internal/v1/logs
`,
			want: "inline credentials",
		},
		{
			name: "otlp bad scheme",
			yml: `
otlp:
  enabled: true
  endpoint: ftp://logs.example.internal/v1/logs
`,
			want: "http:// or https://",
		},
		{
			name: "otlp conflicting auth",
			yml: `
otlp:
  enabled: true
  endpoint: https://logs.example.internal/v1/logs
  bearer_token_file: /etc/schild/otlp.token
  basic_auth:
    username: schild
    password_file: /etc/schild/otlp.pass
`,
			want: "mutually exclusive",
		},
		{
			name: "otlp incomplete basic auth",
			yml: `
otlp:
  enabled: true
  endpoint: https://logs.example.internal/v1/logs
  basic_auth:
    username: schild
`,
			want: "belong together",
		},
		{
			name: "otlp inline Authorization header",
			yml: `
otlp:
  enabled: true
  endpoint: https://logs.example.internal/v1/logs
  headers:
    Authorization: "Bearer secret"
`,
			want: "not allowed inline",
		},
		{
			name: "nats missing urls",
			yml: `
nats:
  enabled: true
`,
			want: "at least one URL",
		},
		{
			name: "nats bad scheme",
			yml: `
nats:
  enabled: true
  urls: ["http://nats.example.internal:4222"]
`,
			want: "nats:// or tls://",
		},
		{
			name: "nats inline credentials",
			yml: `
nats:
  enabled: true
  urls: ["nats://user:pass@nats.example.internal:4222"]
`,
			want: "inline credentials",
		},
		{
			name: "nats multiple auth files",
			yml: `
nats:
  enabled: true
  urls: ["tls://nats.example.internal:4222"]
  creds_file: /etc/schild/nats.creds
  token_file: /etc/schild/nats.token
`,
			want: "at most one of",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(tc.yml)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

// Each value on its own. These were the limits of schild.schema.json.
func TestExportRejectsValuesOutOfRange(t *testing.T) {
	long := strings.Repeat("a", 2049)
	for key, yml := range map[string]string{
		"unknown":                       "queue: 1",
		"ip_mode":                       "ip_mode: half",
		"queue_size":                    "queue_size: 63",
		"batch_size":                    "batch_size: 5001",
		"flush_interval_ms":             "flush_interval_ms: 99",
		"otlp.timeout_ms":               "otlp: {timeout_ms: 499}",
		"nats.timeout_ms":               "nats: {timeout_ms: 60001}",
		"otlp.endpoint":                 "otlp: {endpoint: http://" + long + "}",
		"otlp.basic_auth.username":      "otlp: {basic_auth: {username: " + long + "}}",
		"otlp.basic_auth.password_file": "otlp: {basic_auth: {password_file: pass}}",
		"otlp.bearer_token_file":        "otlp: {bearer_token_file: token}",
		"otlp.headers":                  "otlp: {headers: {\"a b\": x}}",
		"otlp.resource_attributes":      "otlp: {resource_attributes: {Env: prod}}",
		"nats.subject_prefix":           "nats: {subject_prefix: a..b}",
		"nats.urls":                     "nats: {urls: [nats://a, nats://a]}",
		"nats.creds_file":               "nats: {creds_file: ../creds}",
		"nats.nkey_file":                "nats: {nkey_file: nkey}",
		"nats.token_file":               "nats: {token_file: token}",
		"nats.ca_file":                  "nats: {ca_file: ca.pem}",
	} {
		if _, err := parse(yml); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v, want an error that names %s", yml, err, key)
		}
	}
	if _, err := parse("{queue_size: 64, batch_size: 1, flush_interval_ms: 100, otlp: {timeout_ms: 500}, nats: {timeout_ms: 60000}}"); err != nil {
		t.Errorf("the limits themselves: %v", err)
	}
}

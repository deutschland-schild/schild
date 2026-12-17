package config

import (
	"strings"
	"testing"
)

const exportBaseYAML = `
config_version: 0
node_name: gw-1
upstream:
  url: http://127.0.0.1:8081
`

func TestExportDefaults(t *testing.T) {
	s, err := ParseSite([]byte(exportBaseYAML))
	if err != nil {
		t.Fatalf("ParseSite: %v", err)
	}
	if s.Export.Enabled() {
		t.Fatal("export should be disabled by default")
	}
	if !s.Export.EventsEnabled() {
		t.Fatal("events stream default should be true")
	}
	if s.Export.Streams.Requests {
		t.Fatal("requests stream default should be false")
	}
	if s.Export.IPMode != ExportIPTruncated {
		t.Fatalf("ip_mode = %q, want %q", s.Export.IPMode, ExportIPTruncated)
	}
	if s.Export.QueueSize != DefaultExportQueueSize {
		t.Fatalf("queue_size = %d, want %d", s.Export.QueueSize, DefaultExportQueueSize)
	}
	if s.Export.BatchSize != DefaultExportBatchSize {
		t.Fatalf("batch_size = %d, want %d", s.Export.BatchSize, DefaultExportBatchSize)
	}
	if s.Export.FlushIntervalMS != DefaultExportFlushIntervalMS {
		t.Fatalf("flush_interval_ms = %d, want %d", s.Export.FlushIntervalMS, DefaultExportFlushIntervalMS)
	}
	if s.Export.NATS.SubjectPrefix != DefaultNATSSubjectPrefix {
		t.Fatalf("nats.subject_prefix = %q, want %q", s.Export.NATS.SubjectPrefix, DefaultNATSSubjectPrefix)
	}
}

func TestExportValidBothSinks(t *testing.T) {
	yml := exportBaseYAML + `
export:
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
	s, err := ParseSite([]byte(yml))
	if err != nil {
		t.Fatalf("ParseSite: %v", err)
	}
	if !s.Export.Enabled() || !s.Export.OTLP.Enabled || !s.Export.NATS.Enabled {
		t.Fatal("expected both sinks enabled")
	}
	if !s.Export.Streams.Requests || !s.Export.EventsEnabled() {
		t.Fatal("expected both streams enabled")
	}
	if s.Export.IPMode != ExportIPFull {
		t.Fatalf("ip_mode = %q, want full", s.Export.IPMode)
	}
	if s.Export.OTLP.ResourceAttributes["deployment.environment"] != "prod" {
		t.Fatalf("resource_attributes = %v", s.Export.OTLP.ResourceAttributes)
	}
	if s.Export.OTLP.Headers["AccountID"] != "0" {
		t.Fatalf("headers = %v", s.Export.OTLP.Headers)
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
export:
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
export:
  otlp:
    enabled: true
`,
			want: "endpoint is required",
		},
		{
			name: "otlp inline credentials",
			yml: `
export:
  otlp:
    enabled: true
    endpoint: https://user:secret@logs.example.internal/v1/logs
`,
			want: "inline credentials",
		},
		{
			name: "otlp bad scheme",
			yml: `
export:
  otlp:
    enabled: true
    endpoint: ftp://logs.example.internal/v1/logs
`,
			want: "http:// or https://",
		},
		{
			name: "otlp conflicting auth",
			yml: `
export:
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
export:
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
export:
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
export:
  nats:
    enabled: true
`,
			want: "at least one URL",
		},
		{
			name: "nats bad scheme",
			yml: `
export:
  nats:
    enabled: true
    urls: ["http://nats.example.internal:4222"]
`,
			want: "nats:// or tls://",
		},
		{
			name: "nats inline credentials",
			yml: `
export:
  nats:
    enabled: true
    urls: ["nats://user:pass@nats.example.internal:4222"]
`,
			want: "inline credentials",
		},
		{
			name: "nats multiple auth files",
			yml: `
export:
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
			_, err := ParseSite([]byte(exportBaseYAML + tc.yml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

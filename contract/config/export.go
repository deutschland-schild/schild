package config

import (
	"net/url"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract"
)

// Export configures optional, non-blocking export of this node's own local
// events and requests to external systems (MVP-40). Off by default.
type Export struct {
	Streams         ExportStreams `json:"streams"`
	IPMode          string        `json:"ip_mode"`
	QueueSize       int           `json:"queue_size"`
	BatchSize       int           `json:"batch_size"`
	FlushIntervalMS int           `json:"flush_interval_ms"`
	OTLP            OTLPExport    `json:"otlp"`
	NATS            NATSExport    `json:"nats"`
}

// ExportStreams selects which local streams are exported.
type ExportStreams struct {
	Events   *bool `json:"events"`
	Requests bool  `json:"requests"`
}

// ExportIPMode values for Export.IPMode.
const (
	ExportIPTruncated = "truncated"
	ExportIPFull      = "full"
	ExportIPNone      = "none"
)

// Defaults of export (schild.schema.json).
const (
	DefaultExportQueueSize       = 8192
	DefaultExportBatchSize       = 500
	DefaultExportFlushIntervalMS = 1000
	DefaultExportTimeoutMS       = 5000
	DefaultNATSSubjectPrefix     = "schild"
)

// OTLPExport configures the OpenTelemetry OTLP/HTTP JSON (gzip) logs sink.
type OTLPExport struct {
	Enabled            bool              `json:"enabled"`
	Endpoint           string            `json:"endpoint"`
	BearerTokenFile    string            `json:"bearer_token_file"`
	BasicAuth          ExportBasicAuth   `json:"basic_auth"`
	Headers            map[string]string `json:"headers"`
	TimeoutMS          int               `json:"timeout_ms"`
	ResourceAttributes map[string]string `json:"resource_attributes"`
}

// ExportBasicAuth holds HTTP Basic auth settings with password read from disk.
type ExportBasicAuth struct {
	Username     string `json:"username"`
	PasswordFile string `json:"password_file"`
}

// NATSExport configures the NATS sink (Core NATS or JetStream).
type NATSExport struct {
	Enabled       bool     `json:"enabled"`
	URLs          []string `json:"urls"`
	SubjectPrefix string   `json:"subject_prefix"`
	JetStream     bool     `json:"jetstream"`
	CredsFile     string   `json:"creds_file"`
	NKeyFile      string   `json:"nkey_file"`
	TokenFile     string   `json:"token_file"`
	CAFile        string   `json:"ca_file"`
	TimeoutMS     int      `json:"timeout_ms"`
}

// Enabled reports whether at least one export sink is enabled.
func (e *Export) Enabled() bool {
	return e.OTLP.Enabled || e.NATS.Enabled
}

// EventsEnabled reports whether the security events stream is enabled.
func (e *Export) EventsEnabled() bool {
	return e.Streams.Events == nil || *e.Streams.Events
}

// FlushInterval returns the configured flush interval as a time.Duration.
func (e *Export) FlushInterval() time.Duration {
	if e.FlushIntervalMS <= 0 {
		return time.Duration(DefaultExportFlushIntervalMS) * time.Millisecond
	}
	return time.Duration(e.FlushIntervalMS) * time.Millisecond
}

// Timeout returns the OTLP HTTP timeout.
func (o *OTLPExport) Timeout() time.Duration {
	if o.TimeoutMS <= 0 {
		return time.Duration(DefaultExportTimeoutMS) * time.Millisecond
	}
	return time.Duration(o.TimeoutMS) * time.Millisecond
}

// Timeout returns the NATS publish/connect timeout.
func (n *NATSExport) Timeout() time.Duration {
	if n.TimeoutMS <= 0 {
		return time.Duration(DefaultExportTimeoutMS) * time.Millisecond
	}
	return time.Duration(n.TimeoutMS) * time.Millisecond
}

func (e *Export) defaults() {
	if e.Streams.Events == nil {
		on := true
		e.Streams.Events = &on
	}
	orStr(&e.IPMode, ExportIPTruncated)
	orInt(&e.QueueSize, DefaultExportQueueSize)
	orInt(&e.BatchSize, DefaultExportBatchSize)
	orInt(&e.FlushIntervalMS, DefaultExportFlushIntervalMS)
	orInt(&e.OTLP.TimeoutMS, DefaultExportTimeoutMS)
	orStr(&e.NATS.SubjectPrefix, DefaultNATSSubjectPrefix)
	orInt(&e.NATS.TimeoutMS, DefaultExportTimeoutMS)
}

func (e *Export) check() error {
	if !e.Enabled() {
		return nil
	}
	if !e.EventsEnabled() && !e.Streams.Requests {
		return contract.Errf(contract.CodeConfig, "export: at least one stream (events or requests) must be enabled when a sink is enabled")
	}
	if e.OTLP.Enabled {
		if err := e.OTLP.check(); err != nil {
			return err
		}
	}
	if e.NATS.Enabled {
		if err := e.NATS.check(); err != nil {
			return err
		}
	}
	return nil
}

func (o *OTLPExport) check() error {
	if o.Endpoint == "" {
		return contract.Errf(contract.CodeConfig, "export.otlp.endpoint is required when export.otlp.enabled is true")
	}
	u, err := url.Parse(o.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return contract.Errf(contract.CodeConfig, "export.otlp.endpoint %q must be an http:// or https:// URL with a host", o.Endpoint)
	}
	if u.User != nil {
		return contract.Errf(contract.CodeConfig, "export.otlp.endpoint must not carry inline credentials; use bearer_token_file or basic_auth.password_file")
	}
	hasBasic := o.BasicAuth.Username != "" || o.BasicAuth.PasswordFile != ""
	if hasBasic && (o.BasicAuth.Username == "" || o.BasicAuth.PasswordFile == "") {
		return contract.Errf(contract.CodeConfig, "export.otlp.basic_auth: username and password_file belong together")
	}
	if o.BearerTokenFile != "" && hasBasic {
		return contract.Errf(contract.CodeConfig, "export.otlp: bearer_token_file and basic_auth are mutually exclusive")
	}
	for k := range o.Headers {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "cookie" || lk == "proxy-authorization" {
			return contract.Errf(contract.CodeConfig, "export.otlp.headers: %q is not allowed inline; use bearer_token_file or basic_auth", k)
		}
	}
	return nil
}

func (n *NATSExport) check() error {
	if len(n.URLs) == 0 {
		return contract.Errf(contract.CodeConfig, "export.nats.urls requires at least one URL when export.nats.enabled is true")
	}
	for _, raw := range n.URLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "nats" && u.Scheme != "tls") || u.Host == "" {
			return contract.Errf(contract.CodeConfig, "export.nats.urls: %q must be a nats:// or tls:// URL with a host", raw)
		}
		if u.User != nil {
			return contract.Errf(contract.CodeConfig, "export.nats.urls: %q must not carry inline credentials; use creds_file, nkey_file or token_file", raw)
		}
	}
	authCount := 0
	for _, f := range []string{n.CredsFile, n.NKeyFile, n.TokenFile} {
		if strings.TrimSpace(f) != "" {
			authCount++
		}
	}
	if authCount > 1 {
		return contract.Errf(contract.CodeConfig, "export.nats: set at most one of creds_file, nkey_file, token_file")
	}
	return nil
}

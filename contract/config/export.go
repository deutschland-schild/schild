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
	Streams         ExportStreams      `json:"streams"`
	IPMode          string             `json:"ip_mode"`
	QueueSize       int                `json:"queue_size"`
	BatchSize       int                `json:"batch_size"`
	FlushIntervalMS int                `json:"flush_interval_ms"`
	VictoriaLogs    VictoriaLogsExport `json:"victorialogs"`
	NATS            NATSExport         `json:"nats"`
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

// DefaultVictoriaLogsStreamFields are the default low-cardinality _stream_fields.
var DefaultVictoriaLogsStreamFields = []string{"node", "site", "stream", "type"}

// VictoriaLogsExport configures the VictoriaLogs HTTP NDJSON sink.
type VictoriaLogsExport struct {
	Enabled         bool                   `json:"enabled"`
	URL             string                 `json:"url"`
	BearerTokenFile string                 `json:"bearer_token_file"`
	BasicAuth       VictoriaLogsBasicAuth  `json:"basic_auth"`
	TimeoutMS       int                    `json:"timeout_ms"`
	StreamFields    []string               `json:"stream_fields"`
	ExtraFields     map[string]string      `json:"extra_fields"`
}

// VictoriaLogsBasicAuth holds HTTP Basic auth settings for VictoriaLogs.
type VictoriaLogsBasicAuth struct {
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
	return e.VictoriaLogs.Enabled || e.NATS.Enabled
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

// Timeout returns the VictoriaLogs HTTP timeout.
func (v *VictoriaLogsExport) Timeout() time.Duration {
	if v.TimeoutMS <= 0 {
		return time.Duration(DefaultExportTimeoutMS) * time.Millisecond
	}
	return time.Duration(v.TimeoutMS) * time.Millisecond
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
	orInt(&e.VictoriaLogs.TimeoutMS, DefaultExportTimeoutMS)
	if len(e.VictoriaLogs.StreamFields) == 0 {
		e.VictoriaLogs.StreamFields = append([]string(nil), DefaultVictoriaLogsStreamFields...)
	}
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
	if e.VictoriaLogs.Enabled {
		if err := e.VictoriaLogs.check(); err != nil {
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

func (v *VictoriaLogsExport) check() error {
	if v.URL == "" {
		return contract.Errf(contract.CodeConfig, "export.victorialogs.url is required when export.victorialogs.enabled is true")
	}
	u, err := url.Parse(v.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return contract.Errf(contract.CodeConfig, "export.victorialogs.url %q must be an http:// or https:// URL with a host", v.URL)
	}
	if u.User != nil {
		return contract.Errf(contract.CodeConfig, "export.victorialogs.url must not carry inline credentials; use bearer_token_file or basic_auth.password_file")
	}
	hasBasic := v.BasicAuth.Username != "" || v.BasicAuth.PasswordFile != ""
	if hasBasic && (v.BasicAuth.Username == "" || v.BasicAuth.PasswordFile == "") {
		return contract.Errf(contract.CodeConfig, "export.victorialogs.basic_auth: username and password_file belong together")
	}
	if v.BearerTokenFile != "" && hasBasic {
		return contract.Errf(contract.CodeConfig, "export.victorialogs: bearer_token_file and basic_auth are mutually exclusive")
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

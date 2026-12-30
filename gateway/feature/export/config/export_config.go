// Package config is what an operator can set for the export: the JSON of the Caddy
// module schild.export, its defaults and its checks. It imports nothing of the export,
// so the module, the service and the sinks can all use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// ExportConfig says what this gateway sends of its own events and requests, and where
// to (MVP-40). Without an enabled sink it sends nothing. In the Caddyfile it is the
// block export of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.export
//
// A change needs a reload.
type ExportConfig struct {
	Streams       StreamsConfig  `json:"streams"`
	IPMode        string         `json:"ip_mode"`
	QueueSize     int            `json:"queue_size"`
	BatchSize     int            `json:"batch_size"`
	FlushInterval caddy.Duration `json:"flush_interval"`
	OTLP          OTLPConfig     `json:"otlp"`
	NATS          NATSConfig     `json:"nats"`
}

// StreamsConfig selects which local streams are exported.
type StreamsConfig struct {
	Events   *bool `json:"events"`
	Requests bool  `json:"requests"`
}

// Values for ExportConfig.IPMode.
const (
	IPTruncated = "truncated"
	IPFull      = "full"
	IPNone      = "none"
)

// Defaults of what is not set.
const (
	DefaultQueueSize     = 8192
	DefaultBatchSize     = 500
	DefaultFlushInterval = caddy.Duration(time.Second)
	DefaultTimeout       = caddy.Duration(5 * time.Second)
	DefaultSubjectPrefix = "schild"
)

// OTLPConfig configures the OpenTelemetry OTLP/HTTP JSON (gzip) logs sink.
type OTLPConfig struct {
	Enabled            bool              `json:"enabled" caddyfile:"switch"`
	Endpoint           string            `json:"endpoint" caddyfile:"argument"`
	BearerTokenFile    string            `json:"bearer_token_file"`
	BasicAuth          BasicAuthConfig   `json:"basic_auth"`
	Headers            map[string]string `json:"headers" caddyfile:"secret"`
	Timeout            caddy.Duration    `json:"timeout"`
	ResourceAttributes map[string]string `json:"resource_attributes" caddyfile:"secret"`
}

// BasicAuthConfig holds HTTP Basic auth settings with password read from disk.
type BasicAuthConfig struct {
	Username     string `json:"username" caddyfile:"secret"`
	PasswordFile string `json:"password_file"`
}

// NATSConfig configures the NATS sink (Core NATS or JetStream).
type NATSConfig struct {
	Enabled       bool           `json:"enabled" caddyfile:"switch"`
	URLs          []string       `json:"urls" caddyfile:"argument"`
	SubjectPrefix string         `json:"subject_prefix"`
	JetStream     bool           `json:"jetstream"`
	CredsFile     string         `json:"creds_file"`
	NKeyFile      string         `json:"nkey_file"`
	TokenFile     string         `json:"token_file"`
	CAFile        string         `json:"ca_file"`
	Timeout       caddy.Duration `json:"timeout"`
}

// Enabled reports whether at least one export sink is enabled.
func (e *ExportConfig) Enabled() bool {
	return e.OTLP.Enabled || e.NATS.Enabled
}

// EventsEnabled reports whether the security events stream is enabled.
func (e *ExportConfig) EventsEnabled() bool {
	return e.Streams.Events == nil || *e.Streams.Events
}

// SetDefaults fills in what is not set.
func (e *ExportConfig) SetDefaults() {
	if e.Streams.Events == nil {
		on := true
		e.Streams.Events = &on
	}
	config_defaults.SetIfZero(&e.IPMode, IPTruncated)
	config_defaults.SetIfZero(&e.QueueSize, DefaultQueueSize)
	config_defaults.SetIfZero(&e.BatchSize, DefaultBatchSize)
	config_defaults.SetIfZero(&e.FlushInterval, DefaultFlushInterval)
	config_defaults.SetIfZero(&e.OTLP.Timeout, DefaultTimeout)
	config_defaults.SetIfZero(&e.NATS.SubjectPrefix, DefaultSubjectPrefix)
	config_defaults.SetIfZero(&e.NATS.Timeout, DefaultTimeout)
}

// Check refuses settings that no export can run with. Call it after SetDefaults.
func (e *ExportConfig) Check() error {
	if err := e.checkLimits(); err != nil {
		return err
	}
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

func (o *OTLPConfig) check() error {
	if o.Endpoint == "" {
		return contract.Errf(contract.CodeConfig, "export.otlp needs an endpoint: otlp <url>")
	}
	u, err := url.Parse(o.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return contract.Errf(contract.CodeConfig, "export.otlp.endpoint must be an http:// or https:// URL with a host")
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

func (n *NATSConfig) check() error {
	if len(n.URLs) == 0 {
		return contract.Errf(contract.CodeConfig, "export.nats.urls requires at least one URL when export.nats.enabled is true")
	}
	for i, raw := range n.URLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "nats" && u.Scheme != "tls") || u.Host == "" {
			return contract.Errf(contract.CodeConfig, "export.nats.urls: number %d must be a nats:// or tls:// URL with a host", i+1)
		}
		if u.User != nil {
			return contract.Errf(contract.CodeConfig, "export.nats.urls: number %d must not carry inline credentials; use creds_file, nkey_file or token_file", i+1)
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

// checkLimits checks each value on its own, also those of a sink that is switched off.
func (e *ExportConfig) checkLimits() error {
	if !slices.Contains([]string{IPTruncated, IPFull, IPNone}, e.IPMode) {
		return invalid("ip_mode", "%q is not truncated, full or none", e.IPMode)
	}
	for _, n := range []struct {
		key             string
		value, min, max int
	}{
		{"queue_size", e.QueueSize, 64, 131072},
		{"batch_size", e.BatchSize, 1, 5000},
	} {
		if n.value < n.min || n.value > n.max {
			return invalid(n.key, "%d is not between %d and %d", n.value, n.min, n.max)
		}
	}
	for _, t := range []struct {
		key   string
		set   caddy.Duration
		least time.Duration
	}{
		{"flush_interval", e.FlushInterval, 100 * time.Millisecond},
		{"otlp.timeout", e.OTLP.Timeout, 500 * time.Millisecond},
		{"nats.timeout", e.NATS.Timeout, 500 * time.Millisecond},
	} {
		if err := duration_settings.Check(t.set, time.Millisecond, t.least, time.Minute); err != nil {
			return invalid(t.key, "%v", err)
		}
	}
	for _, s := range []struct {
		key, value string
		max        int
	}{
		{"otlp.endpoint", e.OTLP.Endpoint, 2048},
		{"otlp.basic_auth.username", e.OTLP.BasicAuth.Username, 256},
		{"nats.subject_prefix", e.NATS.SubjectPrefix, 128},
	} {
		if utf8.RuneCountInString(s.value) > s.max {
			return invalid(s.key, "longer than %d characters", s.max)
		}
	}
	for _, p := range []struct{ key, path string }{
		{"otlp.bearer_token_file", e.OTLP.BearerTokenFile},
		{"otlp.basic_auth.password_file", e.OTLP.BasicAuth.PasswordFile},
		{"nats.creds_file", e.NATS.CredsFile},
		{"nats.nkey_file", e.NATS.NKeyFile},
		{"nats.token_file", e.NATS.TokenFile},
		{"nats.ca_file", e.NATS.CAFile},
	} {
		if p.path != "" && !absolutePath.MatchString(p.path) {
			return invalid(p.key, "%q is not an absolute path of letters, digits and ._/-", p.path)
		}
	}
	if err := checkPairs("otlp.headers", e.OTLP.Headers, headerName); err != nil {
		return err
	}
	if err := checkPairs("otlp.resource_attributes", e.OTLP.ResourceAttributes, attributeName); err != nil {
		return err
	}
	if !subjectPrefix.MatchString(e.NATS.SubjectPrefix) {
		return invalid("nats.subject_prefix", "%q is not a NATS subject", e.NATS.SubjectPrefix)
	}
	if len(e.NATS.URLs) > 16 {
		return invalid("nats.urls", "more than 16")
	}
	for i, u := range e.NATS.URLs {
		if u == "" || utf8.RuneCountInString(u) > 512 || slices.Contains(e.NATS.URLs[:i], u) {
			return invalid("nats.urls", "number %d is empty, twice in the list or longer than 512 characters", i+1)
		}
	}
	return nil
}

var (
	absolutePath  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,511}$`)
	headerName    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	attributeName = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	subjectPrefix = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)
)

// checkPairs checks names and values that are sent as they are.
func checkPairs(key string, pairs map[string]string, name *regexp.Regexp) error {
	if len(pairs) > 16 {
		return invalid(key, "more than 16")
	}
	for k, v := range pairs {
		if !name.MatchString(k) {
			return invalid(key, "%q is no valid name", k)
		}
		if utf8.RuneCountInString(v) > 256 {
			return invalid(key, "the value of %s is longer than 256 characters", k)
		}
	}
	return nil
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "export."+key+": "+format, args...)
}

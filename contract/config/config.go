// Package config loads schild.yaml (client) and lab.yaml (lab):
// YAML 1.2 -> JSON -> contracts/config/*.schema.json -> strict typed decode
// -> defaults -> checks that live in code, not only in the schema
// (test profile never in release builds).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/jsonx"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/contract/verify"
)

// Default paths and environment variables (contracts/conventions.md).
const (
	SitePathDefault = "/etc/schild/schild.yaml"
	SitePathEnv     = "SCHILD_CONFIG"
	LabPathDefault  = "/etc/schild-lab/lab.yaml"
	LabPathEnv      = "SCHILD_LAB_CONFIG"
)

// ErrTestProfileInRelease is returned when a release build sees profile test.
var ErrTestProfileInRelease = errors.New("config: profile test is not available in release builds")

// Site is schild.yaml.
type Site struct {
	ConfigVersion int    `json:"config_version"`
	Profile       string `json:"profile"`
	// Mode is not a setting any more (D89): ParseSite sets it to observe for
	// the test profile, in which nothing blocks, and to autoblock otherwise.
	// LegacyMode keeps what schild.yaml said, for the warning at the start.
	Mode        string      `json:"mode"`
	LegacyMode  string      `json:"-"`
	NodeName    string      `json:"node_name"`
	Listen      SiteListen  `json:"listen"`
	Upstream    Upstream    `json:"upstream"`
	Ingress     Ingress     `json:"ingress"`
	WAF         WAF         `json:"waf"`
	Storage     Storage     `json:"storage"`
	Retention   Retention   `json:"retention"`
	WaitingPage WaitingPage `json:"waiting_page"` // v0.5 (D37, MVP-23 step 1)
	// Websites (D110, MVP-34): settings of single websites by website id.
	Websites map[string]Website `json:"websites,omitempty"`
	Audit    Audit              `json:"audit"` // MVP-36, D108
}

// Audit is the audit log (contracts/audit.md).
type Audit struct {
	// KeepDays is audit.keep_days as schild.yaml says it: a number of days
	// or "unlimited"; nil is the default. Read it with Days.
	KeepDays any `json:"keep_days,omitempty"`
	// Stream is "stdout" or the path of a file; "" is no copy.
	Stream string `json:"stream,omitempty"`
}

// AuditKeepDefault is audit.keep_days when schild.yaml does not set it.
const AuditKeepDefault = 365

// Days returns audit.keep_days: the days an entry of a change is kept, 0
// for unlimited.
func (a Audit) Days() int64 {
	switch v := a.KeepDays.(type) {
	case string:
		return 0 // the schema allows the word unlimited alone
	case json.Number:
		if n, err := v.Int64(); err == nil && n > 0 {
			return n
		}
	case float64:
		if v > 0 {
			return int64(v)
		}
	case int:
		if v > 0 {
			return int64(v)
		}
	case int64:
		if v > 0 {
			return v
		}
	}
	return AuditKeepDefault
}

// Defaults of the CRS, also what the agent API and the dashboard show without the module
// that inspects the requests (D101).
const (
	DefaultParanoiaLevel           = 1
	DefaultInboundAnomalyThreshold = 5
)

// Website is what schild.yaml sets for one website (D110, MVP-34,
// contracts/website-scope.md section 3). A key it leaves open is the one of
// the gateway.
type Website struct {
	Rules WebsiteRules `json:"rules"`
}

// WebsiteRules are the rule repositories of one website.
type WebsiteRules struct {
	CRS      WebsiteRuleRepository `json:"crs"`
	Crowdsec WebsiteRuleRepository `json:"crowdsec"`
	Local    WebsiteRuleRepository `json:"local"`
}

// WebsiteRuleRepository is one rule repository on one website.
type WebsiteRuleRepository struct {
	State string `json:"state,omitempty"`
}

// State returns the state the website sets for a repository, "" for none.
func (r *WebsiteRules) State(repository string) string {
	switch repository {
	case "crs":
		return r.CRS.State
	case "crowdsec":
		return r.Crowdsec.State
	case "local":
		return r.Local.State
	}
	return ""
}

// RuleState is the state of a rule repository on a website: the state the
// website sets, else gateway, the one of the gateway. website "" is a request
// without a website. A repository the gateway has off is off on every website: the
// one WAF instance does not load its rules.
func (s *Site) RuleState(website, repository, gateway string) string {
	if gateway == "off" || website == "" {
		return gateway
	}
	if w, ok := s.Websites[website]; ok {
		if own := w.Rules.State(repository); own != "" {
			return own
		}
	}
	return gateway
}

// WaitingPage is the v0.5 (D37, MVP-23 step 1) switch of the waiting page
// for schild's own overload answers (contract/waitingpage).
type WaitingPage struct {
	Enabled *bool `json:"enabled"`
}

// On reports whether the waiting page is served (default true).
func (w *WaitingPage) On() bool { return w.Enabled == nil || *w.Enabled }

type SiteListen struct {
	Proxy   string `json:"proxy"`
	Metrics string `json:"metrics"`
	Health  string `json:"health,omitempty"`
}

type Upstream struct {
	URL       string `json:"url"`
	TimeoutMS int    `json:"timeout_ms"`
	// SiteHosts (v0.5, D36): public host names of the one website behind
	// the proxy; the first names it (contract/websites).
	SiteHosts []string `json:"site_hosts,omitempty"`
}

// IsZero reports whether no upstream key is set.
func (u Upstream) IsZero() bool {
	return u.URL == "" && u.TimeoutMS == 0 && len(u.SiteHosts) == 0
}

// Ingress is client address handling and, since v0.4 (MVP-19, D31), the
// operator's Caddyfile. With Caddyfile set, listen.proxy and upstream are
// absent (schema) and the Caddyfile decides listeners and backends.
type Ingress struct {
	Caddyfile           string   `json:"caddyfile,omitempty"`
	CaddyStorage        string   `json:"storage,omitempty"`
	UnprotectedSites    []string `json:"unprotected_sites,omitempty"`
	TrustedProxies      []string `json:"trusted_proxies"`
	ClientIPHeaders     []string `json:"client_ip_headers"`
	ExposeServerHeaders bool     `json:"expose_server_headers"`
}

type WAF struct {
	RequestBodyLimitBytes int `json:"request_body_limit_bytes"`
	EvalTimeoutMS         int `json:"eval_timeout_ms"`
	// v0.4 addendum (2026-10-28): bounded WAF evaluation. MaxConcurrentEvals
	// 0 = derived at run time (GOMAXPROCS, at least 2). The environment
	// variables SCHILD_WAF_MAX_EVALS and SCHILD_WAF_QUEUE_WAIT_MS stay as
	// overrides for the test lab and win over these keys.
	MaxConcurrentEvals int `json:"max_concurrent_evals,omitempty"`
	QueueWaitMS        int `json:"queue_wait_ms"`
	// v0.5 (D41): resource limits of request bodies (contract/bodylimit).
	Body WAFBody `json:"body"`
	// v0.5 (D45): requests waiting for the backend (contract/bodylimit).
	Requests WAFRequests `json:"requests"`
	// v0.5 (D46): open connections (contract/bodylimit).
	Connections       WAFConnections `json:"connections"`
	RawBodyLimitBytes int64          `json:"raw_body_limit_bytes"`
}

// WAFConnections limits the open connections (D46). MaxOpen 0 = derived from the
// memory at run time (bodylimit.ConnLimit).
type WAFConnections struct {
	MaxPerClient  int `json:"max_per_client"`
	MaxPerNetwork int `json:"max_per_network"`
	MaxOpen       int `json:"max_open,omitempty"`
}

// WAFRequests limits the requests waiting for the backend (D45). MaxWaiting 0 =
// derived from the memory at run time (bodylimit.RequestLimit).
type WAFRequests struct {
	MaxWaitingPerClient  int `json:"max_waiting_per_client"`
	MaxWaitingPerNetwork int `json:"max_waiting_per_network"`
	MaxWaiting           int `json:"max_waiting,omitempty"`
}

// WAFBody limits the request bodies being read (D41). MaxInFlight 0 = derived
// from the memory at run time (bodylimit.InFlightLimit).
type WAFBody struct {
	MaxPerClient     int   `json:"max_per_client"`
	MaxPerNetwork    int   `json:"max_per_network"`
	MaxInFlight      int   `json:"max_in_flight,omitempty"`
	MaxInFlightBytes int64 `json:"max_in_flight_bytes"`
	// D44: memory of bodies waiting for the backend. MaxWaitingBytes 0 =
	// derived from the memory at run time (bodylimit.WaitingLimit).
	MaxWaitingBytesPerClient  int64 `json:"max_waiting_bytes_per_client"`
	MaxWaitingBytesPerNetwork int64 `json:"max_waiting_bytes_per_network"`
	MaxWaitingBytes           int64 `json:"max_waiting_bytes,omitempty"`
	// D45: large bodies being read. 0 = derived from the memory at run time
	// (bodylimit.LargeInFlightLimit).
	MaxLargeInFlight int `json:"max_large_in_flight,omitempty"`
}

type Storage struct {
	Path string `json:"path"`
}

type Retention struct {
	RawIPDays     int `json:"raw_ip_days"`
	EventsDays    int `json:"events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"summaries_days"`
}

func boolp(b bool) *bool      { return &b }
func intp(i int) *int         { return &i }
func f64p(f float64) *float64 { return &f }
func orStr(s *string, d string) {
	if *s == "" {
		*s = d
	}
}
func orInt(i *int, d int) {
	if *i == 0 {
		*i = d
	}
}

func (s *Site) defaults() {
	orStr(&s.Profile, "production")
	if !s.CaddyIngress() {
		// The plain proxy only exists without a Caddyfile.
		orStr(&s.Listen.Proxy, "0.0.0.0:8080")
		orInt(&s.Upstream.TimeoutMS, 30000)
	}
	orStr(&s.Listen.Metrics, "127.0.0.1:9101")
	if s.Ingress.TrustedProxies == nil {
		s.Ingress.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
	}
	orInt(&s.WAF.RequestBodyLimitBytes, 13107200)
	orInt(&s.WAF.EvalTimeoutMS, 1000)
	orInt(&s.WAF.QueueWaitMS, 100)
	orInt(&s.WAF.Body.MaxPerClient, bodylimit.DefaultMaxPerClient)
	orInt(&s.WAF.Body.MaxPerNetwork, bodylimit.DefaultMaxPerNetwork)
	if s.WAF.Body.MaxInFlightBytes == 0 {
		s.WAF.Body.MaxInFlightBytes = bodylimit.DefaultMaxInFlightBytes
	}
	if s.WAF.Body.MaxWaitingBytesPerClient == 0 {
		s.WAF.Body.MaxWaitingBytesPerClient = bodylimit.DefaultMaxWaitingBytesPerClient
	}
	if s.WAF.Body.MaxWaitingBytesPerNetwork == 0 {
		s.WAF.Body.MaxWaitingBytesPerNetwork = bodylimit.DefaultMaxWaitingBytesPerNetwork
	}
	orInt(&s.WAF.Requests.MaxWaitingPerClient, bodylimit.DefaultMaxWaitingPerClient)
	orInt(&s.WAF.Requests.MaxWaitingPerNetwork, bodylimit.DefaultMaxWaitingPerNetwork)
	orInt(&s.WAF.Connections.MaxPerClient, bodylimit.DefaultMaxConnsPerClient)
	orInt(&s.WAF.Connections.MaxPerNetwork, bodylimit.DefaultMaxConnsPerNetwork)
	if s.WAF.RawBodyLimitBytes == 0 {
		s.WAF.RawBodyLimitBytes = bodylimit.DefaultRawLimitBytes
	}
	orStr(&s.Storage.Path, "/var/lib/schild")
	orInt(&s.Retention.RawIPDays, 14)
	orInt(&s.Retention.EventsDays, 14)
	orInt(&s.Retention.MaxSizeMB, 100)
	orInt(&s.Retention.SummariesDays, 90)
	if s.WaitingPage.Enabled == nil {
		s.WaitingPage.Enabled = boolp(true) // D37: default on (decided by the initiator 2026-10-29)
	}
}

// ParseSite parses schild.yaml bytes.
func ParseSite(b []byte) (*Site, error) {
	j, err := YAMLToJSON(b)
	if err != nil {
		return nil, contract.Errf(contract.CodeMalformed, "%v", err)
	}
	return ParseSiteJSON(j)
}

// ParseSiteJSON parses the JSON form (used by the dashboard settings API).
func ParseSiteJSON(j []byte) (*Site, error) {
	v, err := verify.Document(verify.DocConfigSite, j, &verify.Context{})
	if err != nil {
		return nil, err
	}
	var s Site
	if err := jsonx.Decode(v, &s); err != nil {
		return nil, contract.Errf(contract.CodeSchema, "%v", err)
	}
	s.dropMode()
	s.defaults()
	if err := s.check(); err != nil {
		return nil, err
	}
	return &s, nil
}

// ModeObserve and ModeAutoblock are the values of Site.Mode (D89).
const (
	ModeObserve   = "observe"
	ModeAutoblock = "autoblock"
)

// dropMode turns the old protection mode into what it means now (D89). The
// test profile observes: nothing blocks. autoblock and review mean nothing any
// more, and observe is OnlyDetects.
func (s *Site) dropMode() {
	s.LegacyMode = s.Mode
	s.Mode = ModeAutoblock
	if s.Profile == "test" {
		s.Mode = ModeObserve
	}
}

// OnlyDetects reports the old mode observe in schild.yaml: the rule repositories whose
// state nobody set detect, so a gateway that only watched does not start to block after
// an update.
func (s *Site) OnlyDetects() bool { return s.LegacyMode == ModeObserve && s.Profile != "test" }

// ModeWarning says what happened to an old mode in schild.yaml, "" when
// there was none (D89).
func (s *Site) ModeWarning() string {
	switch {
	case s.LegacyMode == "":
		return ""
	case s.OnlyDetects():
		return "schild.yaml: mode is gone (D89); mode observe now sets every rule repository without a state of its own to detect. Remove mode and set apps.schild.modules.waf.<repository>.state in the config of Caddy instead"
	}
	return "schild.yaml: mode is gone (D89) and ignored; every rule repository, scenario and limit has its own switch. Remove the line mode"
}

// Warnings collects what schild.yaml says that no longer applies (D89).
func (s *Site) Warnings() []string {
	var out []string
	for _, w := range []string{s.ModeWarning()} {
		if w != "" {
			out = append(out, w)
		}
	}
	return out
}

// LoadSite reads path, or $SCHILD_CONFIG, or the default path.
func LoadSite(path string) (*Site, error) {
	if path == "" {
		path = os.Getenv(SitePathEnv)
	}
	if path == "" {
		path = SitePathDefault
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) > contract.MaxConfigBytes {
		return nil, contract.Errf(contract.CodeOversize, "%s: %d bytes", path, len(b))
	}
	s, err := ParseSite(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// check enforces rules in code, independent of the schema.
func (s *Site) check() error {
	if s.Profile == "test" {
		if keys.Release {
			return ErrTestProfileInRelease
		}
	}
	if err := s.checkWAFBody(); err != nil {
		return err
	}
	if s.CaddyIngress() {
		if !s.Upstream.IsZero() || s.Listen.Proxy != "" {
			return contract.Errf(contract.CodeConfig, "ingress.caddyfile with upstream or listen.proxy")
		}
	} else if s.Upstream.URL == "" {
		return contract.Errf(contract.CodeConfig, "upstream required without ingress.caddyfile")
	}
	if err := s.checkHealthListen(); err != nil {
		return err
	}
	return nil
}

// checkHealthListen ensures the optional dedicated load-balancer readiness
// listener does not collide with the other listeners.
func (s *Site) checkHealthListen() error {
	h := s.Listen.Health
	if h == "" {
		return nil
	}
	if h == s.Listen.Metrics || (s.Listen.Proxy != "" && h == s.Listen.Proxy) {
		return contract.Errf(contract.CodeConfig, "listen.health %s equals listen.metrics or listen.proxy", h)
	}
	return nil
}

// CaddyIngress reports whether `schild run` loads the operator's Caddyfile
// instead of proxying listen.proxy to upstream (v0.4, MVP-19).
func (s *Site) CaddyIngress() bool {
	return s.Ingress.Caddyfile != ""
}

// checkWAFBody: the body limits nest (D41), and one body of the largest size
// must fit max_in_flight_bytes, a multipart body counted twice.
func (s *Site) checkWAFBody() error {
	b := s.WAF.Body
	if msg := bodylimit.CheckConfig(b.MaxPerClient, b.MaxPerNetwork, b.MaxInFlight, b.MaxInFlightBytes, int64(s.WAF.RequestBodyLimitBytes),
		b.MaxWaitingBytesPerClient, b.MaxWaitingBytesPerNetwork, b.MaxWaitingBytes); msg != "" {
		return contract.Errf(contract.CodeConfig, "%s", msg)
	}
	q := s.WAF.Requests
	if msg := bodylimit.CheckRequests(q.MaxWaitingPerClient, q.MaxWaitingPerNetwork, q.MaxWaiting); msg != "" {
		return contract.Errf(contract.CodeConfig, "%s", msg)
	}
	n := s.WAF.Connections
	if msg := bodylimit.CheckConnections(n.MaxPerClient, n.MaxPerNetwork, n.MaxOpen); msg != "" {
		return contract.Errf(contract.CodeConfig, "%s", msg)
	}
	return nil
}

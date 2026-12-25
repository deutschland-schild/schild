// Package config loads schild.yaml (client) and lab.yaml (lab):
// YAML 1.2 -> JSON -> contracts/config/*.schema.json -> strict typed decode
// -> defaults -> checks that live in code, not only in the schema
// (test profile never in release builds).
package config

import (
	"errors"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/contract"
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
	// Mode is no setting (D89): ParseSite makes it observe for the test profile, in
	// which nothing blocks, and autoblock otherwise.
	Mode     string     `json:"-"`
	NodeName string     `json:"node_name"`
	Listen   SiteListen `json:"listen"`
	Upstream Upstream   `json:"upstream"`
	Ingress  Ingress    `json:"ingress"`
	Storage  Storage    `json:"storage"`
}

// Defaults of the CRS, also what the agent API and the dashboard show without the module
// that inspects the requests (D101).
const (
	DefaultParanoiaLevel           = 1
	DefaultInboundAnomalyThreshold = 5
)

type SiteListen struct {
	Proxy  string `json:"proxy"`
	Health string `json:"health,omitempty"`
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
	TrustedProxies      []string `json:"trusted_proxies"`
	ClientIPHeaders     []string `json:"client_ip_headers"`
	ExposeServerHeaders bool     `json:"expose_server_headers"`
}

type Storage struct {
	Path string `json:"path"`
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
	if s.Ingress.TrustedProxies == nil {
		s.Ingress.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
	}
	orStr(&s.Storage.Path, "/var/lib/schild")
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
	s.setMode()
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

func (s *Site) setMode() {
	s.Mode = ModeAutoblock
	if s.Profile == "test" {
		s.Mode = ModeObserve
	}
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
	if h == s.Listen.Proxy {
		return contract.Errf(contract.CodeConfig, "listen.health %s equals listen.proxy", h)
	}
	return nil
}

// CaddyIngress reports whether `schild run` loads the operator's Caddyfile
// instead of proxying listen.proxy to upstream (v0.4, MVP-19).
func (s *Site) CaddyIngress() bool {
	return s.Ingress.Caddyfile != ""
}

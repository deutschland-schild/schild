// Package config is what an operator can set for the server check: the JSON of the Caddy
// module schild.server_check, its defaults and its checks. It imports nothing of the server
// check, so the module, the service and the command `schild check` can all use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/host_check"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// ServerCheckConfig says where the reports about the servers come from
// (contracts/host-check.md). In the Caddyfile it is the
// block server_check of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.server_check
//
// A change needs a reload.
type ServerCheckConfig struct {
	ReportDir   string       `json:"report_dir"`   // where `schild check` writes
	KeepReports int          `json:"keep_reports"` // for each server
	Agents      AgentsConfig `json:"agents"`
}

// AgentsConfig is the gateway side of schild-agent.
type AgentsConfig struct {
	Enabled bool `json:"enabled" caddyfile:"switch"`
	// Listen has no default: the listener starts only on an address the operator chose.
	Listen string    `json:"listen" caddyfile:"argument"`
	TLS    TLSConfig `json:"tls"`
	// Interval is how often an agent reports. An agent that is silent for twice as long shows as not reporting.
	Interval caddy.Duration `json:"interval"`
	// EnrolmentCodeLifetime is how long a one-time code is valid.
	EnrolmentCodeLifetime caddy.Duration `json:"enrolment_code_lifetime"`
	Keys                  []AgentKey     `json:"keys" caddyfile:"each=key"`
}

// TLSConfig names the certificate files of the listener.
type TLSConfig struct {
	CertFile string `json:"cert_file" caddyfile:"argument"`
	KeyFile  string `json:"key_file" caddyfile:"argument"`
}

// AgentKey is an agent enrolled by its public key, without a one-time code.
type AgentKey struct {
	KeyID     string `json:"keyid" caddyfile:"argument"`
	PublicKey string `json:"public_key"`
	Hostname  string `json:"hostname"`
	// Revoked keeps the key, so that its reports are answered with "revoked".
	Revoked bool `json:"revoked"`
}

// allowAgentsEnv switches app servers with schild-agent back on (TEST ONLY: the test lab
// and tests). They are not part of the first gateway version (ADR-0012). Release builds
// never honour it, like the other test hooks.
const allowAgentsEnv = "SCHILD_HOST_AGENTS"

// SetDefaults fills in what is not set.
func (c *ServerCheckConfig) SetDefaults() {
	config_defaults.SetIfZero(&c.ReportDir, host_check.DefaultReportDir)
	config_defaults.SetIfZero(&c.KeepReports, 30)
	config_defaults.SetIfZero(&c.Agents.Interval, caddy.Duration(duration_settings.Day))
	config_defaults.SetIfZero(&c.Agents.EnrolmentCodeLifetime, caddy.Duration(30*time.Minute))
}

// Check refuses values out of range. Call it after SetDefaults. What a gateway may not run with, CheckAgentsAllowed and TestKeys say.
func (c *ServerCheckConfig) Check() error {
	if c.KeepReports < 1 || c.KeepReports > 365 {
		return invalid("keep_reports", "%d is not between 1 and 365", c.KeepReports)
	}
	if err := duration_settings.Check(c.Agents.Interval, time.Minute, 5*time.Minute, 7*duration_settings.Day); err != nil {
		return invalid("agents.interval", "%v", err)
	}
	if err := duration_settings.Check(c.Agents.EnrolmentCodeLifetime, time.Minute, 5*time.Minute, duration_settings.Day); err != nil {
		return invalid("agents.enrolment_code_lifetime", "%v", err)
	}
	for _, p := range []struct{ key, path string }{
		{"report_dir", c.ReportDir},
		{"agents.tls.cert_file", c.Agents.TLS.CertFile},
		{"agents.tls.key_file", c.Agents.TLS.KeyFile},
	} {
		if p.path != "" && !absolutePath.MatchString(p.path) {
			return invalid(p.key, "%q is not an absolute path of letters, digits and ._/-", p.path)
		}
	}
	if c.Agents.Listen != "" && !hostPort.MatchString(c.Agents.Listen) {
		return invalid("agents.listen", "%q is not HOST:PORT", c.Agents.Listen)
	}
	return checkKeys(c.Agents.Keys)
}

var (
	absolutePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,511}$`)
	hostPort     = regexp.MustCompile(`^([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])?:[0-9]{1,5}$`)
	keyID        = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,127}$`)
	publicKey    = regexp.MustCompile(`^ed25519:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)
	hostname     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}$`)
)

func checkKeys(agents []AgentKey) error {
	if len(agents) > 256 {
		return invalid("agents.keys", "more than 256")
	}
	for i, k := range agents {
		if !keyID.MatchString(k.KeyID) {
			return invalid("agents.keys", "keyid %q is missing or no key id (lower-case letters, digits and ._/-)", k.KeyID)
		}
		if !publicKey.MatchString(k.PublicKey) {
			return invalid("agents.keys", "public_key of %s is missing or not ed25519:BASE64", k.KeyID)
		}
		if k.Hostname != "" && !hostname.MatchString(k.Hostname) {
			return invalid("agents.keys", "hostname %q of %s is no lower-case host name", k.Hostname, k.KeyID)
		}
		// One public key, one identity.
		if slices.ContainsFunc(agents[:i], func(o AgentKey) bool { return o.KeyID == k.KeyID }) {
			return invalid("agents.keys", "duplicate keyid %q", k.KeyID)
		}
		if slices.ContainsFunc(agents[:i], func(o AgentKey) bool { return o.PublicKey == k.PublicKey }) {
			return invalid("agents.keys", "duplicate public key %q", k.PublicKey)
		}
	}
	return nil
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "server_check."+key+": "+format, args...)
}

// CheckAgentsAllowed refuses agents in the first gateway version (ADR-0012): no agent
// listener, no enrolment, no agent keys. The server check of the gateway itself stays.
func (c *ServerCheckConfig) CheckAgentsAllowed(getenv func(string) string) error {
	return c.checkAgentsAllowed(getenv, keys.Release)
}

func (c *ServerCheckConfig) checkAgentsAllowed(getenv func(string) string, release bool) error {
	hook := getenv(allowAgentsEnv) == "1"
	if hook && !release {
		return nil
	}
	if c.Agents.Enabled || len(c.Agents.Keys) > 0 {
		msg := "server_check.agents: app servers with schild-agent are not part of this version; remove agents from the settings of the module server_check, the server check of this host keeps working"
		if hook {
			msg += " (" + allowAgentsEnv + " is a test lab switch and is ignored in release builds)"
		}
		return errors.New(msg)
	}
	return nil
}

// TestKeys reports the agent keys that are test material and not revoked. No gateway
// starts with one, except in the test lab (preflight.OverrideEnv).
func (c *ServerCheckConfig) TestKeys() *preflight.Report {
	r := preflight.New("schild")
	for _, k := range c.Agents.Keys {
		if !k.Revoked {
			r.PublicKey("server_check.agents.keys", k.KeyID, k.PublicKey)
		}
	}
	return r
}

// CheckTrust reports whether every agent key can be trusted. Release builds refuse test
// keys here, also revoked ones.
func (c *ServerCheckConfig) CheckTrust() error {
	trusted := keys.NewTrustStore()
	for _, k := range c.Agents.Keys {
		pub, err := keys.ParsePublicKey(k.PublicKey)
		if err != nil {
			return fmt.Errorf("agent key %s: %w", k.KeyID, err)
		}
		if err := trusted.Add(keys.TrustedKey{KeyID: k.KeyID, Public: pub, Purposes: []contract.Purpose{contract.PurposeAgent}}); err != nil {
			return err
		}
	}
	return nil
}

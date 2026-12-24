// Package caddymodule embeds Caddy v2 as the HTTP server of `schild run`.
// Every request passes the Caddy module http.handlers.schild. Two ways to
// load it:
//
//   - Proxy mode (listen.proxy + upstream): BuildConfig renders one route,
//     schild before reverse_proxy, TLS terminates in front of schild.
//   - Ingress mode (ingress.caddyfile, ADR-0014): the operator's Caddyfile
//     is adapted with Caddy's stock Caddyfile adapter and every site block
//     uses the Caddyfile directive `schild` (core/caddy_config). Caddy does TLS and
//     ACME as stock Caddy of the pinned version.
//
// The handler, the directive and the wrapper around the connections are modules
// of the hot path (internal/feature/hot_path/caddymodule), which also puts the wrapper into
// every server.
//
// Standard Caddy modules are compiled in as in the stock `caddy` binary
// (modules/standard), so a Caddyfile behaves as with stock Caddy for
// everything schild does not decide. The stock coraza-caddy module
// (http.handlers.waf) is compiled in as well, for operators who build their
// own Caddy routes; schild does not use it: it needs per-request decisions
// (mode, rule sources with their own state), fail-closed timeouts,
// hard limits and an atomic rule swap, which the stock module (one static WAF
// per config load) does not offer. Both use the same Coraza and the same CRS.
package caddymodule

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile" // stock Caddyfile adapter
	_ "github.com/caddyserver/caddy/v2/modules/standard"          // every module of the stock caddy binary
	_ "github.com/corazawaf/coraza-caddy/v2"                      // stock http.handlers.waf for custom routes
)

// CheckHandler names the module that a build lacks when it has no handler schild. Every
// config of schild names that handler, and Caddy would only say that it does not know it.
func CheckHandler() error {
	if _, err := caddy.GetModule("http.handlers.schild"); err != nil {
		return errors.New("schild: this build has no module schild.hot_path, and it is required: nothing would check the requests. Build it with github.com/deutschland-schild/schild/gateway/caddyplugin/standard")
	}
	return nil
}

// CaddyVersion is the version of the embedded Caddy (module version from the
// build info; "unknown" without it).
func CaddyVersion() string {
	simple, _ := caddy.Version()
	return simple
}

// Options of the embedded server.
type Options struct {
	Listen          string // host:port of the proxy
	Upstream        string // http(s)://host:port of the application
	UpstreamTimeout time.Duration
	TrustedProxies  []string
	DataDir         string
	LogLevel        string // DEBUG INFO WARN ERROR
	// WithoutGate leaves the schild handler out (baseline benchmarks only).
	WithoutGate bool
	// Grace bounds how long a stop waits for running requests (a node of a
	// group, ADR-0010); 0: as Caddy does by default.
	Grace time.Duration
}

// BuildConfig renders the Caddy JSON config.
func BuildConfig(o Options) ([]byte, error) {
	u, err := url.Parse(o.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("caddymod: upstream %q must be http(s)://host[:port]", o.Upstream)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("caddymod: upstream with a path (%q) is not supported; put the prefix into the application or the front proxy", u.Path)
	}
	dial := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			dial = net.JoinHostPort(u.Hostname(), "443")
		} else {
			dial = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	timeout := o.UpstreamTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	transport := map[string]any{
		"protocol":                "http",
		"dial_timeout":            "5s",
		"response_header_timeout": timeout.String(),
	}
	if u.Scheme == "https" {
		transport["tls"] = map[string]any{}
	}
	level := strings.ToUpper(o.LogLevel)
	if level == "" {
		level = "WARN"
	}
	handlers := []any{map[string]any{"handler": "schild"}, map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": []any{map[string]any{"dial": dial}},
		"transport": transport,
	}}
	if o.WithoutGate {
		handlers = handlers[1:]
	}
	server := map[string]any{
		"listen":              []string{o.Listen},
		"automatic_https":     map[string]any{"disable": true},
		"read_header_timeout": "10s",
		"read_timeout":        "5m",
		"idle_timeout":        "2m",
		"max_header_bytes":    1 << 20,
		"protocols":           []string{"h1"}, // no h2c: nothing here needs it, and a front proxy passing Upgrade: h2c would open a stream it cannot see into
		"routes":              []any{map[string]any{"handle": handlers}},
	}
	if len(o.TrustedProxies) > 0 {
		server["trusted_proxies"] = map[string]any{"source": "static", "ranges": o.TrustedProxies}
	}
	cfg := map[string]any{
		"admin":   map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": level, "encoder": map[string]any{"format": "json"}}}},
		"storage": map[string]any{"module": "file_system", "root": filepath.Join(o.DataDir, "caddy")},
		"apps": map[string]any{
			"http": httpApp(server, o.Grace),
			// TLS terminates in front of schild: no certificate storage work.
			"tls": map[string]any{"disable_storage_check": true, "disable_storage_clean": true, "disable_ocsp_stapling": true},
		},
	}
	return json.Marshal(cfg)
}

func httpApp(server map[string]any, grace time.Duration) map[string]any {
	h := map[string]any{"servers": map[string]any{"schild": server}}
	if grace > 0 {
		h["grace_period"] = grace.String()
	}
	return h
}

package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/clientip"
)

// AdminSocketPath is the socket of Caddy's admin API below the data
// directory: `schild reload` and the host commands reach the gateway there.
func AdminSocketPath(dataDir string) string { return filepath.Join(dataDir, "caddy-admin.sock") }

// CaddyConfig turns the schild.yaml body, read from path, into the Caddy JSON
// that serves it (`--adapter schild`): the site listeners of proxy mode or of
// the Caddyfile that ingress.caddyfile names, the app schild with the content
// of schild.yaml, and the admin API on a socket only the user of schild
// opens. It reads files and changes none.
func CaddyConfig(path string, body []byte) (cfgJSON []byte, warnings []string, err error) {
	cfg, base, err := loadConfig(path, body)
	if err != nil {
		return nil, nil, err
	}
	if err := CheckHostAgents(cfg, os.Getenv); err != nil {
		return nil, nil, err
	}
	dataDir, err := filepath.Abs(DataDir(cfg, ""))
	if err != nil {
		return nil, nil, err
	}
	var m map[string]any
	if cfg.CaddyIngress() {
		// The Caddyfile of the operator holds the sites and the log.
		m, warnings, err = configFromCaddyfile(cfg, dataDir)
	} else {
		// No Caddyfile: one site in front of upstream.url, and the log.
		m, err = configFromUpstream(cfg, dataDir)
	}
	if err != nil {
		return nil, warnings, err
	}
	m["admin"] = map[string]any{
		"listen": "unix/" + AdminSocketPath(dataDir) + "|0600",
		// The files of the operator are the configuration. A stored copy
		// would be a second one.
		"config": map[string]any{"persist": false},
	}
	apps, _ := m["apps"].(map[string]any)
	if apps == nil {
		apps = map[string]any{}
		m["apps"] = apps
	}
	apps["schild"] = map[string]any{"config_file": path, "site": base}
	cfgJSON, err = json.Marshal(m)
	return cfgJSON, warnings, err
}

// configFromCaddyfile is the config of the Caddyfile in force, checked, with
// the website of each site block.
func configFromCaddyfile(cfg *config.Site, dataDir string) (map[string]any, []string, error) {
	text, sent, err := CaddyfileInForce(cfg, dataDir)
	if err != nil {
		return nil, nil, fmt.Errorf("ingress: %w", err)
	}
	var warnings []string
	var body []byte // nil: the file
	if sent {
		body = text
		warnings = append(warnings, "the Caddyfile sent with schild ingress load is in force, "+cfg.Ingress.Caddyfile+" was not read. schild ingress reload --file goes back to the file")
	}
	ing, err := ingressFor(cfg, dataDir, body)
	if ing != nil {
		warnings = append(warnings, ing.Check.Warnings...)
	}
	if err != nil {
		return nil, warnings, fmt.Errorf("ingress: %w", err)
	}
	for _, p := range caddymod.DNSTokenProblems(ing.JSON) {
		warnings = append(warnings, p+"; schild serves the certificates it holds and obtains or renews none that needs this token")
	}
	view := deriveWebsitesOf(cfg, dataDir, nil, body)
	if notDerived(view) {
		return nil, warnings, fmt.Errorf("ingress: the websites cannot be read from the Caddyfile: %w", view.Err)
	}
	bound, err := caddymod.BindWebsites(ing.JSON, view.Set.RouteWebsite)
	if err != nil {
		return nil, warnings, fmt.Errorf("ingress: %w", err)
	}
	var m map[string]any
	err = json.Unmarshal(bound, &m)
	return m, warnings, err
}

// configFromUpstream is the config without a Caddyfile: the site of
// upstream.url, and a log on stderr with one level for schild and one for
// Caddy, which says little at its default WARN.
func configFromUpstream(cfg *config.Site, dataDir string) (map[string]any, error) {
	site, err := upstreamSite(cfg, dataDir)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(site, &m); err != nil {
		return nil, err
	}
	encoder := map[string]any{"format": "json"}
	if strings.EqualFold(os.Getenv("SCHILD_LOG_FORMAT"), "text") {
		encoder["format"] = "console"
	}
	m["logging"] = map[string]any{"logs": map[string]any{
		"default": map[string]any{"level": logLevel("SCHILD_CADDY_LOG_LEVEL", "WARN"), "encoder": encoder, "exclude": []string{"schild"}},
		"schild":  map[string]any{"level": logLevel("SCHILD_LOG_LEVEL", "INFO"), "encoder": encoder, "include": []string{"schild"}},
	}}
	return m, nil
}

// logLevel is the log level in the environment variable name.
func logLevel(name, unset string) string {
	if v := os.Getenv(name); v != "" {
		return strings.ToUpper(v)
	}
	return unset
}

// upstreamSite is the one site without a Caddyfile: listen.proxy in front of
// upstream.url.
func upstreamSite(cfg *config.Site, dataDir string) ([]byte, error) {
	resolver, err := clientip.New(cfg.Ingress.TrustedProxies, cfg.Ingress.ClientIPHeaders)
	if err != nil {
		return nil, err
	}
	trusted := cfg.Ingress.TrustedProxies
	if len(resolver.TooBroad()) > 0 {
		trusted = nil // Caddy believes no forwarding header either (FEAT-01)
	}
	var grace time.Duration
	if cfg.Cluster.Enabled {
		grace = cfg.Cluster.Drain.Grace()
	}
	return caddymod.BuildConfig(caddymod.Options{Listen: cfg.Listen.Proxy, Upstream: cfg.Upstream.URL, UpstreamTimeout: time.Duration(cfg.Upstream.TimeoutMS) * time.Millisecond,
		TrustedProxies: trusted, DataDir: dataDir, Grace: grace})
}

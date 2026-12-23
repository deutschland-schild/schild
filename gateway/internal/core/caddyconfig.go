package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/operator_caddyfile"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// CaddyConfig turns the schild.yaml body, read from path, into the Caddy JSON
// that serves it (`--adapter schild`): the site listeners of proxy mode or of
// the Caddyfile that ingress.caddyfile names, the app schild with the content
// of schild.yaml, and the admin API on a socket only the user of schild
// opens. It reads files and changes none.
func CaddyConfig(path string, body []byte) (cfgJSON []byte, warnings []string, err error) {
	cfg, base, err := config_file.Parse(path, body)
	if err != nil {
		return nil, nil, err
	}
	if err := config_file.CheckHostAgents(cfg, os.Getenv); err != nil {
		return nil, nil, err
	}
	dataDir := config_file.DataDir(cfg, "")
	var m map[string]any
	var file *Caddyfile
	if cfg.CaddyIngress() {
		// Caddy would name the storage of the group it does not find.
		if err := CheckClusterModule(cfg, caddymodule.Modules()); err != nil {
			return nil, nil, err
		}
		// The Caddyfile of the operator holds the sites and the log.
		m, file, warnings, err = configFromCaddyfile(cfg, dataDir)
	} else {
		// No Caddyfile: one site in front of upstream.url, and the log.
		m, err = configFromUpstream(cfg, dataDir)
	}
	if err != nil {
		return nil, warnings, err
	}
	if cfgJSON, err = withSchild(m, path, base, dataDir, file, modulesOfBuild()); err != nil {
		return nil, warnings, err
	}
	if err := checkOwnListeners(cfg, cfgJSON); err != nil {
		return nil, warnings, err
	}
	return cfgJSON, warnings, nil
}

// checkOwnListeners refuses a config with a site on an address schild opens
// for itself: visitors and the management never share a listener (ADR-0007).
func checkOwnListeners(cfg *config.Site, cfgJSON []byte) error {
	own := []struct{ key, addr string }{{"listen.metrics", cfg.Listen.Metrics}, {"listen.health", cfg.Listen.Health}}
	if *cfg.Dashboard.Enabled {
		own = append(own, struct{ key, addr string }{"listen.dashboard", cfg.Listen.Dashboard})
	}
	if cfg.AgentAPI.On() {
		own = append(own, struct{ key, addr string }{"agent_api.listen", cfg.AgentAPI.Listen})
	}
	if cfg.IntegrationAPI.Enabled {
		own = append(own, struct{ key, addr string }{"integration_api.listen", cfg.IntegrationAPI.Listen})
	}
	if cfg.Cluster.Enabled {
		own = append(own, struct{ key, addr string }{"cluster.listen", cfg.Cluster.Listen})
	}
	for _, l := range own {
		if l.addr == "" {
			continue
		}
		site, err := caddymodule.SiteListenerOn(cfgJSON, l.addr)
		if err != nil {
			return fmt.Errorf("%s: %w", l.key, err)
		}
		if site != "" {
			return fmt.Errorf("%s %s is also the address of a website (%s): give one of them another port", l.key, l.addr, site)
		}
	}
	return nil
}

// configFromCaddyfile is the config of the Caddyfile and the additional config
// behind it, checked, with the website of each site block.
func configFromCaddyfile(cfg *config.Site, dataDir string) (map[string]any, *Caddyfile, []string, error) {
	var warnings []string
	additional, err := operator_caddyfile.AdditionalOrRefusal(cfg, dataDir)
	if errors.Is(err, operator_caddyfile.ErrKeptCaddyfile) {
		return nil, nil, nil, fmt.Errorf("ingress: %w", err)
	}
	if err != nil {
		warnings = append(warnings, err.Error())
	}
	text, err := os.ReadFile(cfg.Ingress.Caddyfile)
	if err != nil {
		return nil, nil, warnings, fmt.Errorf("ingress: %w", err)
	}
	if !utf8.Valid(text) {
		// It travels as JSON, which would replace such a byte.
		return nil, nil, warnings, fmt.Errorf("ingress: %s is not valid UTF-8", cfg.Ingress.Caddyfile)
	}
	// Which websites have numbers of their own is nothing a config of Caddy says.
	n, err := readCaddyfile(cfg, dataDir, nil, 0, text, additional)
	if n.ing != nil {
		warnings = append(warnings, n.ing.Check.Warnings...)
	}
	if err != nil {
		return nil, nil, warnings, fmt.Errorf("ingress: %w", err)
	}
	for _, p := range caddymodule.DNSTokenProblems(n.ing.JSON) {
		warnings = append(warnings, p+"; schild serves the certificates it holds and obtains or renews none that needs this token")
	}
	if n.view.Err != nil {
		warnings = append(warnings, "a Caddyfile block is no website (dropped), the other websites stay: "+n.view.Err.Error())
	}
	if left := websiteSettingsLeft(cfg, n.view); len(left) > 0 {
		warnings = append(warnings, "schild.yaml has settings under websites for "+strings.Join(left, ", ")+", and no website has that id, so they apply to no website. A website is named by the first host of its block: keep that host first, or change the id in schild.yaml")
	}
	var m map[string]any
	err = json.Unmarshal(n.ing.JSON, &m)
	return m, n.caddyfile(""), warnings, err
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
	return caddymodule.BuildConfig(caddymodule.Options{Listen: cfg.Listen.Proxy, Upstream: cfg.Upstream.URL, UpstreamTimeout: time.Duration(cfg.Upstream.TimeoutMS) * time.Millisecond,
		TrustedProxies: trusted, DataDir: dataDir, Grace: grace})
}

package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// The way of a config without a Caddyfile: one site, listen.proxy in front of
// upstream.url.

// configFromUpstream is that config, changed and checked by the modules as one from a
// Caddyfile.
func configFromUpstream(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) (map[string]any, []string, error) {
	next, err := changedUpstream(cfg, dataDir, loaded)
	if err != nil {
		return nil, nil, err
	}
	warnings, err := checkUpstream(loaded, next, nil)
	if err != nil {
		return nil, warnings, err
	}
	var m map[string]any
	err = json.Unmarshal(next, &m)
	return m, warnings, err
}

// CheckUpstreamReload lets the modules of next check the config without a Caddyfile that
// takes the place of the one of running. Both are made anew from their settings.
func CheckUpstreamReload(running, next ConfigFor) (warnings []string, err error) {
	before, err := changedUpstream(running.Site, running.DataDir, running.Loaded)
	if err != nil {
		return nil, err
	}
	after, err := changedUpstream(next.Site, next.DataDir, next.Loaded)
	if err != nil {
		return nil, err
	}
	return checkUpstream(next.Loaded, after, before)
}

// checkUpstream checks next: the site keeps the handler schild whatever a module changed,
// and no module refuses it.
func checkUpstream(loaded map[string]modules.SchildServiceFactory, next, running []byte) ([]string, error) {
	check, err := CheckConfig(next, nil)
	if err != nil {
		return nil, err
	}
	if len(check.Errors) > 0 {
		return nil, fmt.Errorf("the site of upstream.url: %s", strings.Join(check.Errors, "; "))
	}
	warnings, refused := checkByModules(loaded, next, running)
	return warnings, errors.Join(refused...)
}

// changedUpstream is the site with the changes of the modules.
func changedUpstream(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) ([]byte, error) {
	m, err := upstreamWithLog(cfg, dataDir, loaded)
	if err != nil {
		return nil, err
	}
	if err := changeByModules(loaded, m); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// upstreamWithLog is the site of upstream.url, and a log on stderr with one level for schild and one for
// Caddy, which says little at its default WARN.
func upstreamWithLog(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) (map[string]any, error) {
	site, err := upstreamSite(cfg, dataDir, loaded)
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

// upstreamSite is the one site.
func upstreamSite(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) ([]byte, error) {
	resolver, err := clientip.New(cfg.Ingress.TrustedProxies, cfg.Ingress.ClientIPHeaders)
	if err != nil {
		return nil, err
	}
	trusted := cfg.Ingress.TrustedProxies
	if len(resolver.TooBroad()) > 0 {
		trusted = nil // Caddy believes no forwarding header either (FEAT-01)
	}
	var grace time.Duration
	if membership := membershipOf(loaded); membership != nil {
		grace = membership.DrainGrace
	}
	return caddymodule.BuildConfig(caddymodule.Options{Listen: cfg.Listen.Proxy, Upstream: cfg.Upstream.URL, UpstreamTimeout: time.Duration(cfg.Upstream.TimeoutMS) * time.Millisecond,
		TrustedProxies: trusted, DataDir: dataDir, Grace: grace})
}

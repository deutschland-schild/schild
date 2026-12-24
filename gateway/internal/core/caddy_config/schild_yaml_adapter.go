package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// AdaptSchildYAML turns the schild.yaml body, read from path, into the Caddy JSON
// that serves it (`--adapter schild`): the site listeners of proxy mode or of
// the Caddyfile that ingress.caddyfile names, the app schild with the content
// of schild.yaml, and the admin API on a socket only the user of schild
// opens. body can also be such a JSON with settings of modules in it, which stay
// (readAdapterInput). It reads files and changes none.
func AdaptSchildYAML(path string, body []byte) (cfgJSON []byte, warnings []string, err error) {
	input, err := readAdapterInput(path, body)
	if err != nil {
		return nil, nil, err
	}
	cfg, base, err := ParseSettings(input.Path, input.Site)
	if err != nil {
		return nil, nil, err
	}
	settings := caddymodule.WithAllModules(input.Modules)
	if cfg.CaddyIngress() {
		ofFile, err := modulesOfCaddyfile(cfg.Ingress.Caddyfile)
		if err != nil {
			return nil, nil, fmt.Errorf("ingress: %w", err)
		}
		maps.Copy(settings, ofFile)
	}
	loaded, err := caddymodule.LoadModules(settings)
	if err != nil {
		return nil, nil, err
	}
	if err := caddymodule.CheckHandler(); err != nil {
		return nil, nil, err
	}
	dataDir := DataDir(cfg, "")
	var m map[string]any
	var file *Caddyfile
	if cfg.CaddyIngress() {
		// The Caddyfile of the operator holds the sites and the log.
		m, file, warnings, err = configFromCaddyfile(cfg, dataDir, loaded)
	} else {
		// No Caddyfile: one site in front of upstream.url, and the log.
		m, warnings, err = ConfigFor{Site: cfg, DataDir: dataDir, Loaded: loaded}.configFromUpstream()
	}
	if err != nil {
		return nil, warnings, err
	}
	if cfgJSON, err = AddSchild(m, input.Path, base, dataDir, file, settings); err != nil {
		return nil, warnings, err
	}
	if err := CheckModuleListeners(cfg, loaded); err != nil {
		return nil, warnings, err
	}
	if err := checkNoWebsiteOn(append(listenersOfSite(cfg), listenersOfModules(loaded)...), cfgJSON); err != nil {
		return nil, warnings, err
	}
	return cfgJSON, warnings, nil
}

// configFromCaddyfile is the config of the Caddyfile and the site blocks of the modules
// behind it, checked, with the website of each site block.
func configFromCaddyfile(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) (map[string]any, *Caddyfile, []string, error) {
	var warnings []string
	added, err := SiteBlocksOrRefusal(cfg, dataDir)
	if errors.Is(err, ErrKeptCaddyfile) {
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
	f := ConfigFor{Site: cfg, DataDir: dataDir, Loaded: loaded}
	added, leftOut := f.withoutNewAddresses(text, added)
	if leftOut != nil {
		warnings = append(warnings, linesOf(leftOut)...)
	}
	n, err := f.CheckCaddyfile(text, added)
	if n.Ingress != nil {
		warnings = append(warnings, n.Ingress.Check.Warnings...)
	}
	if err != nil {
		return nil, nil, warnings, fmt.Errorf("ingress: %w", err)
	}
	for _, p := range DNSTokenProblems(n.Ingress.JSON) {
		warnings = append(warnings, p+"; schild serves the certificates it holds and obtains or renews none that needs this token")
	}
	if n.Websites.Err != nil {
		warnings = append(warnings, "a Caddyfile block is no website (dropped), the other websites stay: "+n.Websites.Err.Error())
	}
	if left := WebsiteSettingsLeft(cfg, n.Websites); len(left) > 0 {
		warnings = append(warnings, "schild.yaml has settings under websites for "+strings.Join(left, ", ")+", and no website has that id, so they apply to no website. A website is named by the first host of its block: keep that host first, or change the id in schild.yaml")
	}
	var m map[string]any
	err = json.Unmarshal(n.Ingress.JSON, &m)
	return m, n.Caddyfile(""), warnings, err
}

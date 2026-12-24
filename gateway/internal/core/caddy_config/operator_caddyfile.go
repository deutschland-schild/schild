package caddy_config

import (
	"errors"
	"os"
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// CheckCaddyfile adapts and checks the Caddyfile of cfg with the routes of the
// data directory. The default storage root is <dataDir>/caddy. loaded are the modules of
// the config by their ID, with their settings.
func CheckCaddyfile(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) (*Ingress, error) {
	ing, _, err := CheckCaddyfileForCommand(cfg, dataDir, loaded)
	return ing, err
}

// CheckCaddyfileForCommand is CheckCaddyfile for a command that only checks (schild
// ingress validate, schild preflight). note says what it could not look at,
// for example because its user has no access to the data directory.
func CheckCaddyfileForCommand(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory) (ing *Ingress, note string, err error) {
	additional, err := AdditionalOrRefusal(cfg, dataDir)
	if errors.Is(err, ErrKeptCaddyfile) {
		return nil, "", err
	}
	if err != nil {
		note = err.Error()
	}
	var text []byte // nil: the file
	if additional != "" {
		if text, err = os.ReadFile(cfg.Ingress.Caddyfile); err != nil {
			return nil, note, err
		}
	}
	n, err := ConfigFor{Site: cfg, DataDir: dataDir, Loaded: loaded}.CheckCaddyfile(text, additional)
	return n.Ingress, note, err
}

// prepareText is PrepareIngress for a gateway with the settings cfg. body is the text in
// place of the file's (nil: the file).
func prepareText(cfg *config.Site, dataDir string, loaded map[string]modules.SchildServiceFactory, body []byte) (*Ingress, error) {
	o := IngressOptions{Caddyfile: cfg.Ingress.Caddyfile, Body: body, Storage: cfg.Ingress.CaddyStorage, ExposeServerHeaders: cfg.Ingress.ExposeServerHeaders,
		DefaultStorage: DefaultStorage(dataDir), Unprotected: cfg.Ingress.UnprotectedSites, TrustedProxies: cfg.Ingress.TrustedProxies, Loaded: loaded}
	if membership := membershipOf(loaded); membership != nil {
		o.Cluster, o.Grace = true, membership.DrainGrace
	}
	return PrepareIngress(o)
}

// WithAdditionalCaddyfile is the Caddyfile text with the additional config behind it.
func WithAdditionalCaddyfile(text []byte, additional string) []byte {
	if additional == "" {
		return text
	}
	return slices.Concat(text, []byte("\n\n"), []byte(additional))
}

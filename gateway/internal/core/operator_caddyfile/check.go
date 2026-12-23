// Package operator_caddyfile reads the Caddyfile that ingress.caddyfile names, puts the
// config of a module behind it (modules.HasCaddyfile), and checks that schild protects
// every website in it. The gateway and the commands of the host use the same check.
package operator_caddyfile

import (
	"errors"
	"os"
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// Check adapts and checks the Caddyfile of cfg with the routes of the
// data directory. The default storage root is <dataDir>/caddy.
func Check(cfg *config.Site, dataDir string) (*caddymodule.Ingress, error) {
	ing, _, err := CheckForCommand(cfg, dataDir)
	return ing, err
}

// CheckForCommand is Check for a command that only checks (schild
// ingress validate, schild preflight). note says what it could not look at,
// for example because its user has no access to the data directory.
func CheckForCommand(cfg *config.Site, dataDir string) (ing *caddymodule.Ingress, note string, err error) {
	additional, err := AdditionalOrRefusal(cfg, dataDir)
	if errors.Is(err, ErrKeptCaddyfile) {
		return nil, "", err
	}
	if err != nil {
		note = err.Error()
	}
	if additional == "" {
		ing, err = CheckText(cfg, dataDir, nil)
		return ing, note, err
	}
	text, err := os.ReadFile(cfg.Ingress.Caddyfile)
	if err != nil {
		return nil, note, err
	}
	ing, err = CheckText(cfg, dataDir, WithAdditional(text, additional))
	return ing, note, err
}

// CheckText is Check with body in place of the file's text (nil: the
// file).
func CheckText(cfg *config.Site, dataDir string, body []byte) (*caddymodule.Ingress, error) {
	return caddymodule.PrepareIngress(caddymodule.IngressOptions{Caddyfile: cfg.Ingress.Caddyfile, Body: body, Storage: cfg.Ingress.CaddyStorage, ExposeServerHeaders: cfg.Ingress.ExposeServerHeaders,
		DefaultStorage: caddymodule.DefaultStorage(dataDir), Unprotected: cfg.Ingress.UnprotectedSites, TrustedProxies: cfg.Ingress.TrustedProxies,
		Cluster: cfg.Cluster.Enabled, Grace: cfg.Cluster.Drain.Grace()})
}

// WithAdditional is the Caddyfile text with the additional config behind it.
func WithAdditional(text []byte, additional string) []byte {
	if additional == "" {
		return text
	}
	return slices.Concat(text, []byte("\n\n"), []byte(additional))
}

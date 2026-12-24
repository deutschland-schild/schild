package caddy_config

import (
	"errors"
	"os"
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// CheckCaddyfile adapts and checks the Caddyfile of cfg with the routes of the
// data directory. The default storage root is <dataDir>/caddy. membership is nil for
// a gateway that runs alone.
func CheckCaddyfile(cfg *config.Site, dataDir string, membership *cluster.Membership) (*Ingress, error) {
	ing, _, err := CheckCaddyfileForCommand(cfg, dataDir, membership)
	return ing, err
}

// CheckCaddyfileForCommand is CheckCaddyfile for a command that only checks (schild
// ingress validate, schild preflight). note says what it could not look at,
// for example because its user has no access to the data directory.
func CheckCaddyfileForCommand(cfg *config.Site, dataDir string, membership *cluster.Membership) (ing *Ingress, note string, err error) {
	additional, err := AdditionalOrRefusal(cfg, dataDir)
	if errors.Is(err, ErrKeptCaddyfile) {
		return nil, "", err
	}
	if err != nil {
		note = err.Error()
	}
	if additional == "" {
		ing, err = CheckCaddyfileText(cfg, dataDir, membership, nil)
		return ing, note, err
	}
	text, err := os.ReadFile(cfg.Ingress.Caddyfile)
	if err != nil {
		return nil, note, err
	}
	ing, err = CheckCaddyfileText(cfg, dataDir, membership, WithAdditionalCaddyfile(text, additional))
	return ing, note, err
}

// CheckCaddyfileText is CheckCaddyfile with body in place of the file's text (nil: the
// file).
func CheckCaddyfileText(cfg *config.Site, dataDir string, membership *cluster.Membership, body []byte) (*Ingress, error) {
	o := IngressOptions{Caddyfile: cfg.Ingress.Caddyfile, Body: body, Storage: cfg.Ingress.CaddyStorage, ExposeServerHeaders: cfg.Ingress.ExposeServerHeaders,
		DefaultStorage: DefaultStorage(dataDir), Unprotected: cfg.Ingress.UnprotectedSites, TrustedProxies: cfg.Ingress.TrustedProxies}
	if membership != nil {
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

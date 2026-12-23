// Package start_checks looks for what would keep the gateway from starting, before it does:
// the keys, the Caddyfile, the disk budget, and what the user schild runs as may read and
// write. `schild run` refuses with it, `schild preflight` and `schild ingress validate` show
// it. Nothing here changes anything on the host.
package start_checks

import (
	"log/slog"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// BeforeRun checks the schild.yaml at path as `schild run` does before Caddy starts. It
// returns the data directory.
func BeforeRun(path string, log *slog.Logger) (dataDir string, err error) {
	cfg, _, err := config_file.Load(path)
	if err != nil {
		return "", err
	}
	if err := checkModules(path, cfg); err != nil {
		return "", err
	}
	_, report, err := checkKeys(path, cfg)
	if err != nil {
		return "", err
	}
	if err := report.Enforce(log); err != nil {
		return "", err
	}
	dir := config_file.DataDir(cfg, "")
	membership, err := membershipIn(path)
	if err != nil {
		return "", err
	}
	if err := checkCaddyfile(cfg, dir, membership, false); err != nil {
		return "", err
	}
	if err := checkDiskBudget(path, cfg, dir, false); err != nil {
		return "", err
	}
	return dir, nil
}

// checkKeys looks for keys and certificates of the test lab in the config at path, whose
// schild.yaml is cfg. An error says that the dashboard cannot listen as its settings say.
func checkKeys(path string, cfg *config.Site) (dashboard.Listener, *preflight.Report, error) {
	listener, err := core.DashboardListenerInFile(path)
	if err != nil {
		return dashboard.Listener{}, nil, err
	}
	report := preflight.Site(cfg)
	report.ServingCert(dashboard.CertFileKey, listener.CertFile)
	return listener, report, nil
}

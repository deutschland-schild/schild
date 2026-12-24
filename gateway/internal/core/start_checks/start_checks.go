// Package start_checks looks for what would keep the gateway from starting, before it does:
// the keys, the Caddyfile, the disk budget, and what the user schild runs as may read and
// write. `schild run` refuses with it, `schild preflight` shows it. Nothing here changes anything on the host.
package start_checks

import (
	"io"
	"log/slog"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
)

// budgetCheck is replaced in tests.
var budgetCheck diskbudget.CheckFunc = diskbudget.Check

// BeforeRun checks the schild.yaml at path as `schild run` does before Caddy starts. It
// returns the data directory.
func BeforeRun(path string, log *slog.Logger) (dataDir string, err error) {
	cfg, _, err := config_file.Load(path)
	if err != nil {
		return "", err
	}
	loaded, err := caddy_config.CheckModules(path, cfg)
	if err != nil {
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
	if err := caddy_config.CheckCaddyfileBeforeStart(io.Discard, cfg, dir, loaded); err != nil {
		return "", err
	}
	if err := diskbudget.CheckBeforeStart(io.Discard, budgetCheck, path, cfg, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// checkKeys looks for keys and certificates of the test lab in the config at path, whose
// schild.yaml is cfg. An error says that the dashboard cannot listen as its settings say.
func checkKeys(path string, cfg *config.Site) (dashboard.Listener, *preflight.Report, error) {
	listener, err := dashboardListener(path)
	if err != nil {
		return dashboard.Listener{}, nil, err
	}
	report := preflight.Site(cfg)
	report.ServingCert(dashboard.CertFileKey, listener.CertFile)
	return listener, report, nil
}

// dashboardListener is where the dashboard listens by the config at path, without an address
// in a build without it.
func dashboardListener(path string) (dashboard.Listener, error) {
	for _, m := range caddymodule.Modules() {
		if m, ok := m.(dashboard.ReadsListener); ok {
			return m.ListenerInFile(path)
		}
	}
	return dashboard.Listener{}, nil
}

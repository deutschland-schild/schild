package preflight

import (
	"cmp"
	"io"
	"log/slog"

	contract "github.com/deutschland-schild/schild/contract/preflight"
	preflight_contract "github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// BeforeRun checks the config at path as `schild run` does before Caddy starts. It
// returns the data directory.
func BeforeRun(path string, log *slog.Logger) (dataDir string, err error) {
	settings, err := caddy_config.LoadSettings(path)
	if err != nil {
		return "", err
	}
	loaded, err := caddy_config.CheckModules(path, settings)
	if err != nil {
		return "", err
	}
	modules := checksOfModules()
	report, err := checkKeys(modules, path)
	if err != nil {
		return "", err
	}
	if err := report.Enforce(log); err != nil {
		return "", err
	}
	dir := settings.DataDirectory("")
	if err := caddy_config.CheckCaddyfileBeforeStart(io.Discard, caddy_config.CaddyfileAt(path), dir, loaded); err != nil {
		return "", err
	}
	if err := checkDiskSpace(io.Discard, modules, path, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// checkDiskSpace refuses a config that lets the gateway store more than the disk has.
func checkDiskSpace(out io.Writer, modules []preflight_contract.Checks, path, dataDir string) (refused error) {
	for _, m := range modules {
		if m.DiskSpace != nil {
			refused = cmp.Or(refused, m.DiskSpace(out, path, dataDir))
		}
	}
	return refused
}

// checkKeys looks for keys and certificates of the test lab in the config at path. An
// error says that a module would refuse its settings.
func checkKeys(modules []preflight_contract.Checks, path string) (*contract.Report, error) {
	report := contract.Gateway()
	for _, m := range modules {
		if m.Keys == nil {
			continue
		}
		if err := m.Keys(path, report); err != nil {
			return nil, err
		}
	}
	return report, nil
}

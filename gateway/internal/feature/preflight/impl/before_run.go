package impl

import (
	"cmp"
	"io"
	"log/slog"

	"github.com/deutschland-schild/schild/contract/config"
	contract "github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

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
	modules := checksOfModules()
	report, err := checkKeys(modules, path, cfg)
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
	if err := checkDiskSpace(io.Discard, modules, path, cfg, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// checkDiskSpace refuses a config that lets the gateway store more than the disk has.
func checkDiskSpace(out io.Writer, modules []preflight.Checks, path string, cfg *config.Site, dataDir string) (refused error) {
	for _, m := range modules {
		if m.DiskSpace != nil {
			refused = cmp.Or(refused, m.DiskSpace(out, path, cfg, dataDir))
		}
	}
	return refused
}

// checkKeys looks for keys and certificates of the test lab in the config at path, whose
// schild.yaml is cfg. An error says that a module would refuse its settings.
func checkKeys(modules []preflight.Checks, path string, cfg *config.Site) (*contract.Report, error) {
	report := contract.Site(cfg)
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

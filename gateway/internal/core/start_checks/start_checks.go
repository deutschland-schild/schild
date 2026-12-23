// Package start_checks looks for what would keep the gateway from starting, before it does:
// the keys, the Caddyfile, the disk budget, and what the user schild runs as may read and
// write. `schild run` refuses with it, `schild preflight` and `schild ingress validate` show
// it. Nothing here changes anything on the host.
package start_checks

import (
	"log/slog"
	"os"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
)

// BeforeRun checks the schild.yaml at path as `schild run` does before Caddy starts. It
// returns the data directory.
func BeforeRun(path string, log *slog.Logger) (dataDir string, err error) {
	cfg, _, err := config_file.Load(path)
	if err != nil {
		return "", err
	}
	if err := config_file.CheckHostAgents(cfg, os.Getenv); err != nil {
		return "", err
	}
	if err := preflight.Site(cfg).Enforce(log); err != nil {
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

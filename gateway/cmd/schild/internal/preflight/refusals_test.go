package preflight

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	preflight_contract "github.com/deutschland-schild/schild/gateway/feature/preflight"
	_ "github.com/deutschland-schild/schild/gateway/feature/server_check/caddymodule" // the module schild.server_check
)

// errFullDisk is what moduleWithFullDisk answers, nil outside of its test.
var errFullDisk error

// moduleWithFullDisk is a module whose data do not fit on the disk.
type moduleWithFullDisk struct{}

func init() { caddy.RegisterModule(moduleWithFullDisk{}) }

func (moduleWithFullDisk) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.with_full_disk", New: func() caddy.Module { return new(moduleWithFullDisk) }}
}

func (moduleWithFullDisk) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return nil, errors.New("nothing is built before the start")
}

func (moduleWithFullDisk) PreflightChecks() preflight_contract.Checks {
	return preflight_contract.Checks{DiskSpace: func(io.Writer, string, string) error { return errFullDisk }}
}

// refusals are the answers of `schild preflight` and of `schild run` to a config with the
// given modules.
func refusals(t *testing.T, modulesInJSON string) map[string]error {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SCHILD_DATA_DIR", dir)
	path := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(path, fmt.Appendf(nil, `{"apps": {"schild": {"node_name": "t", "modules": %s}}}`, modulesInJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	_, beforeRun := BeforeRun(path, slog.Default())
	return map[string]error{"preflight": PreflightCommand.Run([]string{"--config", path}), "run": beforeRun}
}

// TestFullDiskIsRefused: both ask the modules whether their data fit on the disk.
func TestFullDiskIsRefused(t *testing.T) {
	for way, err := range refusals(t, `{}`) {
		if err != nil {
			t.Errorf("%s: %v, and the disk has room", way, err)
		}
	}
	errFullDisk = errors.New("does not fit on the disk")
	t.Cleanup(func() { errFullDisk = nil })
	for way, err := range refusals(t, `{}`) {
		if !errors.Is(err, errFullDisk) {
			t.Errorf("%s: %v, want %v", way, err, errFullDisk)
		}
	}
}

// TestAgentsAreRefusedBeforeTheStart: this version has no agents (ADR-0012), and both say so
// before Caddy loads the config.
func TestAgentsAreRefusedBeforeTheStart(t *testing.T) {
	t.Setenv("SCHILD_HOST_AGENTS", "")
	for _, settings := range []string{
		`{"agents": {"enabled": true, "listen": "127.0.0.1:8790"}}`,
		`{"agents": {"keys": [{"keyid": "a", "public_key": "ed25519:` + strings.Repeat("A", 43) + `="}]}}`,
	} {
		for way, err := range refusals(t, `{"server_check": `+settings+`}`) {
			if err == nil || !strings.Contains(err.Error(), "not part of this version") {
				t.Errorf("%s with %s: %v", way, settings, err)
			}
		}
	}
}

var (
	_ modules.SchildServiceFactory               = moduleWithFullDisk{}
	_ preflight_contract.ProvidesPreflightChecks = moduleWithFullDisk{}
)

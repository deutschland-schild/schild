//go:build !release

package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// checksConfig is a module that only checks the config of Caddy.
type checksConfig struct {
	check func(next, running []byte) error
}

func (checksConfig) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	return idle{}, nil
}

func (m checksConfig) CheckCaddyConfig(next, running []byte, _ modules.CaddyConfigFor) ([]string, error) {
	return nil, m.check(next, running)
}

type idle struct{}

func (idle) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (idle) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (idle) Start()                       {}
func (idle) Stop()                        {}

// AC-11 of RFC-0174: a module compares the config of a reload with the one that runs, and
// can refuse it. At a start it has none to compare with.
func TestModuleChecksTheConfigOfAReload(t *testing.T) {
	const id = "schild.checks_config"
	for name, site := range map[string]string{
		"upstream.url": "upstream: {url: \"http://127.0.0.1:9\"}\n",
		"Caddyfile":    "ingress: {caddyfile: CADDYFILE}\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			caddyfile := filepath.Join(dir, "Caddyfile")
			write := func(text string) {
				t.Helper()
				if err := os.WriteFile(caddyfile, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("http://a.example {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
			yaml := "config_version: 0\nnode_name: t\nstorage: {path: " + filepath.Join(dir, "data") + "}\n" + strings.ReplaceAll(site, "CADDYFILE", caddyfile)
			path := filepath.Join(dir, "schild.yaml")
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.ParseSite([]byte(yaml))
			if err != nil {
				t.Fatal(err)
			}
			// adapted is the Caddyfile as the adapter puts it into the config, nil without one.
			adapted := func(loaded core.LoadedModules) *caddy_config.Caddyfile {
				t.Helper()
				if !cfg.CaddyIngress() {
					return nil
				}
				text, err := os.ReadFile(caddyfile)
				if err != nil {
					t.Fatal(err)
				}
				n, err := caddy_config.ConfigFor{Site: cfg, DataDir: filepath.Join(dir, "data"), Loaded: loaded.Factories}.CheckCaddyfile(text, nil)
				if err != nil {
					t.Fatal(err)
				}
				return n.Caddyfile("")
			}
			with := func(check func(next, running []byte) error) core.LoadedModules {
				loaded := apptest.NeededModules(t)
				loaded.Factories[id] = checksConfig{check: check}
				return loaded
			}

			first := with(func(_, running []byte) error {
				if running != nil {
					t.Errorf("at a start %s runs", running)
				}
				return nil
			})
			gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: path, Caddyfile: adapted(first), Modules: first, NoListeners: true})
			if err != nil {
				t.Fatal(err)
			}
			defer gw.Stop()
			if err := gw.Start(); err != nil {
				t.Fatal(err)
			}
			gw.FirstConfigRuns(t.Context())
			before := gw.RunningModules()[0]

			write("http://a.example, http://b.example {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n")
			compared := false
			refuses := with(func(next, running []byte) error {
				if running == nil {
					return nil // the check of the command
				}
				compared = strings.Contains(string(next), "reverse_proxy") && strings.Contains(string(running), "reverse_proxy") && !strings.Contains(string(running), "b.example")
				return errors.New("not while I run")
			})
			change, err := gw.CheckLoad(t.Context(), path, []byte(yaml), adapted(refuses), false, refuses)
			if err == nil {
				change.Discard()
			}
			if err == nil || !strings.Contains(err.Error(), "module "+id+": not while I run") {
				t.Errorf("the reload: %v", err)
			}
			if !compared {
				t.Error("the check did not get the config that runs")
			}
			if gw.RunningModules()[0] != before {
				t.Error("the refused reload replaced the modules")
			}
			agrees := with(func([]byte, []byte) error { return nil })
			change, err = gw.CheckLoad(t.Context(), path, []byte(yaml), adapted(agrees), false, agrees)
			if err != nil {
				t.Fatal(err)
			}
			change.Discard()
		})
	}
}

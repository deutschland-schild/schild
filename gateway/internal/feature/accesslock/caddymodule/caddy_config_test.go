package caddymodule

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule" // the directive schild
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

const (
	siteA    = "http://a.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	siteB    = "http://b.example.test {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"
	lockOfA  = `{"entries": {"a.example.test": {"protection": {"website": "a.example.test", "scope": "path", "path": "/admin/", "password": true}, "epoch": 1}}}`
	maintenA = `{"entries": {}, "maintenance": {"a.example.test": {"actor": "cli"}}}`
	// What the maintenance switch stored before it was a mode of its own.
	oldMaintenA = `{"entries": {"a.example.test": {"protection": {"website": "a.example.test", "scope": "site", "own_networks": true}, "epoch": 1}}}`
)

// storeLocks writes the row of the locks into the schild.db of dataDir, as a gateway that has
// ended leaves it. "" makes a database without the row.
func storeLocks(t *testing.T, dataDir, row string) {
	t.Helper()
	database, err := store.Open(storage.DatabasePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if row == "" {
		return
	}
	if err := database.Put(t.Context(), impl.StoreKey, []byte(row)); err != nil {
		t.Fatal(err)
	}
}

// AC-13 of RFC-0174: a reload that drops a locked website, takes schild out of its block or
// changes a route of it is refused. The locks come from schild.db, and the check writes
// nothing.
func TestALockedWebsiteKeepsItsRoutes(t *testing.T) {
	dir := embedded_caddy.Dir(t)
	check := func(dataDir, caddyfile string, running *caddy_config.CheckedCaddyfile) (*caddy_config.CheckedCaddyfile, error) {
		f := caddy_config.ConfigFor{DataDir: dataDir,
			Site:   &config.Site{Ingress: config.Ingress{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile", caddyfile)}},
			Loaded: map[string]modules.SchildServiceFactory{"schild.accesslock": new(AccessLockServiceFactory)}}
		if running != nil {
			f.RunningJSON, f.RunningWebsites = running.Ingress.JSON, running.Websites
		}
		return f.CheckCaddyfile(nil, nil)
	}
	changes := map[string]struct {
		caddyfile string
		refused   bool // while a.example.test is locked
	}{
		"the same":           {siteA + siteB, false},
		"another order":      {siteB + siteA, false},
		"only the other one": {siteA + strings.Replace(siteB, "127.0.0.1:9", "127.0.0.1:10", 1), false},
		"a new website":      {siteA + siteB + strings.Replace(siteB, "b.", "c.", 1), false},
		"dropped":            {siteB, true},
		"without schild":     {strings.Replace(siteA, "\tschild\n", "", 1) + siteB, true},
		"another backend":    {strings.Replace(siteA, "127.0.0.1:9", "127.0.0.1:10", 1) + siteB, true},
		"a route before":     {strings.Replace(siteA, "\tschild\n", "\troute /open {\n\t\trespond open\n\t}\n\tschild\n", 1) + siteB, true},
	}
	for name, row := range map[string]string{"access lock": lockOfA, "maintenance mode": maintenA, "old maintenance entry": oldMaintenA, "nothing locked": `{"entries": {}}`, "nothing stored": ""} {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			storeLocks(t, dataDir, row)
			before, _ := os.ReadFile(storage.DatabasePath(dataDir))
			filesBefore, err := os.ReadDir(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			running, err := check(dataDir, siteA+siteB, nil)
			if err != nil {
				t.Fatal(err)
			}
			locked := row != "" && name != "nothing locked"
			for change, c := range changes {
				_, err := check(dataDir, c.caddyfile, running)
				if refused := err != nil; refused != (c.refused && locked) {
					t.Errorf("%s: %v", change, err)
				}
				if err != nil && !strings.Contains(err.Error(), "the access lock or the maintenance mode is on for a.example.test") {
					t.Errorf("%s: %v", change, err)
				}
			}
			// Without a running config there is nothing to compare with.
			if _, err := check(dataDir, siteB, nil); err != nil {
				t.Errorf("a start: %v", err)
			}
			unknown := new(AccessLockServiceFactory).CheckUnknownSites(modules.CaddyConfigFor{DataDir: dataDir, RunningWebsites: running.Websites})
			if (unknown != nil) != locked {
				t.Errorf("sites schild does not know: %v", unknown)
			}
			after, _ := os.ReadFile(storage.DatabasePath(dataDir))
			if !bytes.Equal(before, after) {
				t.Error("the check has written into schild.db")
			}
			filesAfter, err := os.ReadDir(dataDir)
			if err != nil || len(filesAfter) != len(filesBefore) {
				t.Errorf("files of the check: %v, before %v, %v", filesAfter, filesBefore, err)
			}
		})
	}
}

// When the locks cannot be read, nobody knows whether a website is locked: the reload is
// refused. The same holds for a schild.db that somebody moved away while the gateway runs.
func TestLocksThatCannotBeRead(t *testing.T) {
	broken := t.TempDir()
	storeLocks(t, broken, "no JSON")
	for name, dataDir := range map[string]string{"broken": broken, "moved away": t.TempDir()} {
		m := new(AccessLockServiceFactory)
		if _, err := m.CheckCaddyConfig([]byte("{}"), []byte("{}"), modules.CaddyConfigFor{DataDir: dataDir,
			Site: &config.Site{Ingress: config.Ingress{Caddyfile: "/etc/caddy/Caddyfile"}}, Websites: new(modules.WebsitesOfConfig), RunningWebsites: new(modules.WebsitesOfConfig)}); err == nil {
			t.Errorf("%s: the config was taken", name)
		}
		if err := m.CheckUnknownSites(modules.CaddyConfigFor{DataDir: dataDir, RunningWebsites: new(modules.WebsitesOfConfig)}); err == nil {
			t.Errorf("%s: the config with unknown sites was taken", name)
		}
		if files, _ := os.ReadDir(dataDir); name == "moved away" && len(files) > 0 {
			t.Errorf("the check has made files: %v", files)
		}
	}
}

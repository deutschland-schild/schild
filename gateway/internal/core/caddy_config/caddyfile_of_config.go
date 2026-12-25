package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Caddyfile is the Caddyfile a Caddy config was made from, part of the JSON
// of the app schild.
type Caddyfile struct {
	Text string `json:"text"`
	// SiteBlocksOfModules go behind Text.
	SiteBlocksOfModules SiteBlocksOfModules `json:"site_blocks_of_modules,omitempty"`
	// Digest is the SHA-256 of the config that all of it and the files it imports
	// gave. The module reads them again and has to get the same.
	Digest string `json:"digest"`
	// Replaces is the SHA-256 of the Caddyfile a load of the routes started
	// from (InForce.SHA). The load is refused when another one runs by
	// then. Empty for the adapter: Text and SiteBlocksOfModules have to be
	// what the file and the modules say.
	Replaces string `json:"replaces,omitempty"`
}

// CheckedCaddyfile is a Caddyfile that passed the checks of schild. Ingress holds the
// config with the websites bound.
type CheckedCaddyfile struct {
	Ingress             *Ingress
	Text                []byte
	SiteBlocksOfModules SiteBlocksOfModules
	Websites            *modules.WebsitesOfConfig
	// WarningsOfModules are those of Ingress.Check.Warnings that come from the checks of
	// the modules.
	WarningsOfModules []string
}

// Caddyfile is n for the JSON of the app schild. replaces is Caddyfile.Replaces.
func (n *CheckedCaddyfile) Caddyfile(replaces string) *Caddyfile {
	return &Caddyfile{Text: string(n.Text), SiteBlocksOfModules: n.SiteBlocksOfModules, Digest: textSHA(n.Ingress.JSON), Replaces: replaces}
}

// ConfigFor says for which gateway a config of Caddy is made.
type ConfigFor struct {
	Site    *config.Site
	DataDir string
	// Loaded are the modules of the config by their ID, with their settings. They change
	// and check it.
	Loaded map[string]modules.SchildServiceFactory
	// RunningJSON is the config that runs and RunningWebsites are its websites, both nil at
	// a start and in the process of a command.
	RunningJSON     []byte
	RunningWebsites *modules.WebsitesOfConfig
}

// CheckCaddyfile takes text (nil: the file of ingress.caddyfile) with added behind it
// all the way to a config: Caddy's adapter makes JSON of it, the modules change it, the
// core refuses what no module may allow, each website gets its name, and the modules check
// the result. After an error Ingress has what the report shows, nil when there is nothing.
func (f ConfigFor) CheckCaddyfile(text []byte, added SiteBlocksOfModules) (*CheckedCaddyfile, error) {
	n := &CheckedCaddyfile{Text: text, SiteBlocksOfModules: added}
	hosts, err := added.check(f.Site.Ingress.Caddyfile)
	if err != nil {
		return n, err
	}
	body := added.Behind(text)
	if n.Ingress, err = f.prepare(body); err != nil {
		return n, f.blameModules(text, added, err)
	}
	n.Ingress.Check.HostsOfModules = hosts
	if err := f.checkSiteBlocks(text, added, n.Ingress.JSON); err != nil {
		return n, err
	}
	n.Websites = websitesOf(f.Site, body, n.Ingress, nil)
	// Without websites the config is refused below. The checks come first: most often it is
	// a site without schild, and they say how to add it.
	websites := n.Websites
	if NotDerived(n.Websites) {
		websites = nil
	} else {
		if n.Ingress.JSON, err = BindWebsites(n.Ingress.JSON, n.Websites.Set); err != nil {
			return n, err
		}
		if n.Websites.Rules, err = rulesOfWebsites(n.Ingress.JSON); err != nil {
			return n, err
		}
	}
	found := f.checkByModules(n.Ingress.JSON, f.RunningJSON, websites)
	n.WarningsOfModules = found.warnings
	n.Ingress.Check.Warnings = append(n.Ingress.Check.Warnings, found.warnings...)
	n.Ingress.Check.Errors = append(n.Ingress.Check.Errors, found.refusals...)
	if found.err == nil && websites == nil {
		return n, fmt.Errorf("the websites cannot be read from the Caddyfile: %w", n.Websites.Err)
	}
	return n, found.err
}

// CheckCaddyfileOf is CheckCaddyfile for the Caddyfile of a config that Caddy
// provisions.
func (f ConfigFor) CheckCaddyfileOf(file *Caddyfile) (*CheckedCaddyfile, error) {
	n, err := f.CheckCaddyfile([]byte(file.Text), file.SiteBlocksOfModules)
	if err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	if textSHA(n.Ingress.JSON) != file.Digest {
		if n.Ingress.StorageRoot != "" && FileStorageRoot(n.Ingress.JSON) == "" {
			// A module put a storage of its own around the folder, as the group of gateways does.
			return nil, errors.New("ingress: the Caddyfile gives another config here than in the command. After a change of cluster settings in the JSON of Caddy load that file with --adapter schild, which makes the config anew for a gateway of a group. Otherwise a file the Caddyfile imports changed while it was read, or the command has other variables of the environment than schild")
		}
		return nil, errors.New("ingress: the Caddyfile gives another config here than in the command. Either a file it imports changed while it was read: run the command again. Or it uses variables of the environment, and the command has others than schild: use systemctl reload schild")
	}
	return n, nil
}

// CheckFiles checks that the Caddyfile at caddyfile and the site blocks of the modules still
// are what the adapter read. loading are the IDs of the modules that load other site blocks
// right now.
func (file *Caddyfile) CheckFiles(caddyfile, dataDir string, running InForce, loading []string) error {
	// The adapter read the files in the process of the command. They
	// have to hold the same still.
	text, err := os.ReadFile(caddyfile)
	if err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	if string(text) != file.Text {
		return errors.New("ingress: another Caddyfile is in the file than the one the command read, run it again")
	}
	// With site blocks that cannot be read, or that listen where the Caddyfile does not, a
	// start goes on without them. A reload would take them away.
	added, err := ReadSiteBlocksOfModules(dataDir)
	if err != nil {
		return fmt.Errorf("ingress: %w. The running config stays", err)
	}
	for _, id := range modulesIn(added, file.SiteBlocksOfModules, running.SiteBlocksOfModules) {
		// A site block that was loaded a moment ago runs before the module has stored it.
		ahead := slices.Contains(loading, id) && added[id] != running.SiteBlocksOfModules[id]
		if added[id] != file.SiteBlocksOfModules[id] || ahead {
			return fmt.Errorf("ingress: the site blocks of the module %s changed since the command read them, run it again. If the command left some of them out, because they listen where the Caddyfile does not, a reload is refused until they are gone or the Caddyfile opens the address", id)
		}
	}
	return nil
}

// AddSchild adds to the Caddy config m of the sites what makes it a config of
// schild: the app schild, and the admin API on a socket that only the user of
// schild opens. file is nil without a Caddyfile. settings are the JSON of the
// modules by their name.
func AddSchild(m map[string]any, path string, base map[string]any, dataDir string, file *Caddyfile, settings map[string]json.RawMessage) ([]byte, error) {
	m["admin"] = map[string]any{
		"listen": "unix/" + host_commands.SocketPath(dataDir) + "|0600",
		// The files of the operator are the configuration. A stored copy
		// would be a second one.
		"config": map[string]any{"persist": false},
	}
	apps, _ := m["apps"].(map[string]any)
	if apps == nil {
		apps = map[string]any{}
		m["apps"] = apps
	}
	schild := map[string]any{"config_file": path, "site": base, "modules": settings}
	if file != nil {
		schild["caddyfile"] = file
	}
	apps["schild"] = schild
	return json.Marshal(m)
}

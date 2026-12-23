package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/operator_caddyfile"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/lib/buildinfo"
)

// Every Caddyfile reaches the gateway in a Caddy config: from the adapter
// (schild run, schild reload) or from a module that changes its additional
// config (LoadAdditional). The module schild checks it before Caddy starts the
// config (CheckLoad), and puts it in force when the whole config runs (Apply).

// Caddyfile is the Caddyfile a Caddy config was made from, part of the JSON
// of the app schild.
type Caddyfile struct {
	Text string `json:"text"`
	// Additional is config that goes behind Text (operator_caddyfile.Additional).
	Additional string `json:"additional,omitempty"`
	// Digest is the SHA-256 of the config that both and the files they import
	// gave. The module reads them again and has to get the same.
	Digest string `json:"digest"`
	// Replaces is the SHA-256 of the Caddyfile a load of the routes started
	// from (ingressInForce.sha). The load is refused when another one runs by
	// then. Empty for the adapter: Text and Additional have to be what the
	// files hold.
	Replaces string `json:"replaces,omitempty"`
}

// nextIngress is a Caddyfile that passed the checks of schild. ing holds the
// config with the websites bound.
type nextIngress struct {
	ing        *caddymodule.Ingress
	text       []byte
	additional string
	view       *sites.View
}

func (n *nextIngress) caddyfile(replaces string) *Caddyfile {
	return &Caddyfile{Text: string(n.text), Additional: n.additional, Digest: textSHA(n.ing.JSON), Replaces: replaces}
}

// readCaddyfile adapts text with additional behind it, checks it and derives its websites. prev is the
// view of the running gateway, nil at a start. maxTracked is as for deriveWebsites.
func readCaddyfile(cfg *config.Site, dataDir string, membership *cluster.Membership, prev *sites.View, maxTracked int, text []byte, additional string) (*nextIngress, error) {
	n := &nextIngress{text: text, additional: additional}
	body := operator_caddyfile.WithAdditional(text, additional)
	var err error
	if n.ing, err = operator_caddyfile.CheckText(cfg, dataDir, membership, body); err != nil {
		return n, err
	}
	n.view = deriveWebsitesOf(cfg, dataDir, membership, prev, maxTracked, body)
	if notDerived(n.view) {
		return n, fmt.Errorf("the websites cannot be read from the Caddyfile: %w", n.view.Err)
	}
	n.ing.JSON, err = caddymodule.BindWebsites(n.ing.JSON, n.view.Set.RouteWebsite)
	return n, err
}

// readLoaded is readCaddyfile for the Caddyfile of a config that Caddy
// provisions.
func (gw *Gateway) readLoaded(cfg *config.Site, prev *sites.View, file *Caddyfile) (*nextIngress, error) {
	n, err := readCaddyfile(cfg, gw.dataDir, gw.membership, prev, gw.maxTrackedWebsites(), []byte(file.Text), file.Additional)
	if err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	if textSHA(n.ing.JSON) != file.Digest {
		if gw.membership != nil {
			// A group changes the config of Caddy, such as the storage of the certificates.
			return nil, errors.New("ingress: the Caddyfile gives another config here than in the command. After a change of cluster settings in the JSON of Caddy load that file with --adapter schild, which makes the config anew for a gateway of a group. Otherwise a file the Caddyfile imports changed while it was read, or the command has other variables of the environment than schild")
		}
		return nil, errors.New("ingress: the Caddyfile gives another config here than in the command. Either a file it imports changed while it was read: run the command again. Or it uses variables of the environment, and the command has others than schild: use systemctl reload schild")
	}
	return n, nil
}

// checkLoaded checks the Caddyfile of a config that shall take the place of
// the running one. Called with the access lock held.
func (gw *Gateway) checkLoaded(cfg *config.Site, file *Caddyfile) (*nextIngress, error) {
	running := gw.ingress.now()
	if running.json == nil || gw.Draining() {
		return nil, errors.New("ingress: this gateway is starting or stopping")
	}
	if file.Replaces != "" && file.Replaces != running.sha {
		return nil, errors.New("ingress: another Caddyfile was loaded in the meantime, run the command again")
	}
	if file.Replaces == "" {
		// The adapter read the files in the process of the command. They
		// have to hold the same still.
		text, err := os.ReadFile(cfg.Ingress.Caddyfile)
		if err != nil {
			return nil, fmt.Errorf("ingress: %w", err)
		}
		if string(text) != file.Text {
			return nil, errors.New("ingress: another Caddyfile is in the file than the one the command read, run it again")
		}
		// With routes that cannot be read a start goes on without them. A
		// reload would take them away.
		additional, err := operator_caddyfile.Additional(gw.dataDir)
		if err != nil {
			return nil, fmt.Errorf("ingress: %w. The running config stays", err)
		}
		// A route that was loaded a moment ago runs before routes.json has it.
		module, ok, err := modules.Find[modules.ChangesCaddyfile](gw.core())
		if err != nil {
			return nil, err
		}
		ahead := ok && module.CaddyfileChanging() && additional != running.additional
		if additional != file.Additional || ahead {
			return nil, errors.New("ingress: the routes changed since the command read them, run it again")
		}
	}
	n, err := gw.readLoaded(cfg, gw.Sites.View(), file)
	if err != nil {
		return nil, err
	}
	if err := sameStorage(running, n.ing); err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	if err := gw.checkLocked(running, n.view, n.ing.JSON); err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	return n, nil
}

// putInForce takes the websites of n over once Caddy runs it. Requests of the
// old config still find theirs, until OldConfigEnded.
func (gw *Gateway) putInForce(n *nextIngress) {
	gw.Sites.Swap(n.view)
	gw.ingress.set(n)
}

// OldConfigEnded: Caddy has ended the config before the running one, no
// request uses its websites any more.
func (gw *Gateway) OldConfigEnded() { gw.Sites.Settle() }

// FirstConfigRuns: Caddy runs the config this gateway started with.
func (gw *Gateway) FirstConfigRuns(ctx context.Context) {
	cfg := gw.Config()
	if gw.first == nil {
		gw.log.Info("schild running", "profile", cfg.Profile, "proxy", cfg.Listen.Proxy, "upstream", cfg.Upstream.URL,
			"dashboard", gw.dashboardListener().Address, "metrics", cfg.Listen.Metrics, "version", buildinfo.String(), "caddy", caddymodule.CaddyVersion())
		return
	}
	n := gw.first
	gw.auditLoaded(ctx, n)
	gw.ingress.set(n)
	gw.logIngressRuns(cfg, n.ing)
}

// auditLoaded records the Caddyfile of a start or a reload.
func (gw *Gateway) auditLoaded(ctx context.Context, n *nextIngress) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWait)
	defer cancel()
	if err := gw.auditCaddyConfig(ctx, n.ing.JSON, auditlog.Origin{}); err != nil {
		gw.log.Error("audit log: the applied configuration is not recorded", "source", configSourceCaddyfile, "err", err)
	}
}

func (gw *Gateway) logIngressRuns(cfg *config.Site, ing *caddymodule.Ingress) {
	var names []string
	for _, s := range ing.Check.Sites {
		names = append(names, s.Name())
	}
	gw.log.Info("schild running as ingress", "profile", cfg.Profile, "caddyfile", cfg.Ingress.Caddyfile,
		"storage", ing.StorageRoot, "sites", strings.Join(names, "; "), "dashboard", gw.dashboardListener().Address, "metrics", cfg.Listen.Metrics,
		"version", buildinfo.String(), "caddy", caddymodule.CaddyVersion())
}

// loadThroughCaddy gives Caddy the whole config with n in it. The module
// schild checks n again and puts it in force.
func (gw *Gateway) loadThroughCaddy(n *nextIngress, replaces string) error {
	var m map[string]any
	if err := json.Unmarshal(n.ing.JSON, &m); err != nil {
		return err
	}
	cfgJSON, err := withSchild(m, gw.opts.ConfigPath, gw.settingsFile(), gw.dataDir, n.caddyfile(replaces), gw.modules.Load().settings)
	if err != nil {
		return err
	}
	return gw.opts.Load(cfgJSON)
}

// modulesOfBuild lists every module of the build, each with its defaults. It is nil for a
// build without a protection that is on by default: a list would say that somebody left it
// out on purpose (LoadedModules.Listed).
func modulesOfBuild() map[string]json.RawMessage {
	build := LoadedModules{Factories: caddymodule.Modules()}
	if CheckRulesModule(build) != nil || CheckBehaviourModule(build) != nil {
		return nil
	}
	all := map[string]json.RawMessage{}
	for id := range build.Factories {
		all[strings.TrimPrefix(id, "schild.")] = json.RawMessage("{}")
	}
	return all
}

// withSchild adds to the Caddy config m of the sites what makes it a config of
// schild: the app schild, and the admin API on a socket that only the user of
// schild opens. file is nil without a Caddyfile. settings are the modules to run, each
// with its JSON; nil: all of the build.
func withSchild(m map[string]any, path string, base map[string]any, dataDir string, file *Caddyfile, settings map[string]json.RawMessage) ([]byte, error) {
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
	schild := map[string]any{"config_file": path, "site": base}
	if settings != nil {
		schild["modules"] = settings
	}
	if file != nil {
		schild["caddyfile"] = file
	}
	apps["schild"] = schild
	return json.Marshal(m)
}

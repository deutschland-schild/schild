package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/buildinfo"
	"github.com/deutschland-schild/schild/gateway/internal/control"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/deutschland-schild/schild/gateway/internal/sites"
)

// Every Caddyfile reaches the gateway in a Caddy config: from the adapter
// (schild run, schild reload) or from a command and the routes of a group
// (swapIngressOf). The module schild checks it before Caddy starts the config
// (CheckLoad), and puts it in force when the whole config runs (Apply).

// Caddyfile is the Caddyfile a Caddy config was made from, part of the JSON
// of the app schild.
type Caddyfile struct {
	Text string `json:"text"`
	// Digest is the SHA-256 of the config that Text and the files it imports
	// gave. The module reads them again and has to get the same.
	Digest string `json:"digest"`
	// Replaces is the SHA-256 of the text a host command or a load of the
	// routes started from. The load is refused when another one runs by
	// then. Empty for the adapter: Text has to be the one in force
	// (CaddyfileInForce).
	Replaces string `json:"replaces,omitempty"`
}

// nextIngress is a Caddyfile that passed the checks of schild. ing holds the
// config with the websites bound.
type nextIngress struct {
	ing  *caddymod.Ingress
	text []byte
	view *sites.View
}

func (n *nextIngress) caddyfile(replaces string) *Caddyfile {
	return &Caddyfile{Text: string(n.text), Digest: textSHA(n.ing.JSON), Replaces: replaces}
}

// readCaddyfile adapts text, checks it and derives its websites. prev is the
// view of the running gateway, nil at a start.
func readCaddyfile(cfg *config.Site, dataDir string, prev *sites.View, text []byte) (*nextIngress, error) {
	n := &nextIngress{text: text}
	var err error
	if n.ing, err = ingressFor(cfg, dataDir, text); err != nil {
		return n, err
	}
	n.view = deriveWebsitesOf(cfg, dataDir, prev, text)
	if notDerived(n.view) {
		return n, fmt.Errorf("the websites cannot be read from the Caddyfile: %w", n.view.Err)
	}
	n.ing.JSON, err = caddymod.BindWebsites(n.ing.JSON, n.view.Set.RouteWebsite)
	return n, err
}

// readLoaded is readCaddyfile for the Caddyfile of a config that Caddy
// provisions.
func (a *App) readLoaded(cfg *config.Site, prev *sites.View, file *Caddyfile) (*nextIngress, error) {
	n, err := readCaddyfile(cfg, a.dataDir, prev, []byte(file.Text))
	if err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	if textSHA(n.ing.JSON) != file.Digest {
		return nil, errors.New("ingress: the Caddyfile gives another config here than in the command. Either a file it imports changed while it was read: run the command again. Or it uses variables of the environment, and the command has others than schild: use systemctl reload schild")
	}
	return n, nil
}

// checkLoaded checks the Caddyfile of a config that shall take the place of
// the running one. Called with accessMu held.
func (a *App) checkLoaded(cfg *config.Site, file *Caddyfile) (*nextIngress, error) {
	running := a.ingress.now()
	if running.json == nil || a.Draining() {
		return nil, errors.New("ingress: this gateway is starting or stopping")
	}
	if file.Replaces != "" && file.Replaces != running.sha {
		return nil, errors.New("ingress: another Caddyfile was loaded in the meantime, run the command again")
	}
	if file.Replaces == "" {
		// The adapter read the Caddyfile in force in the process of the
		// command. It has to be that one still.
		text, _, err := CaddyfileInForce(cfg, a.dataDir)
		if err != nil {
			return nil, fmt.Errorf("ingress: %w", err)
		}
		if string(text) != file.Text {
			return nil, errors.New("ingress: another Caddyfile is in force than the one the command read, run it again")
		}
	}
	n, err := a.readLoaded(cfg, a.Sites.View(), file)
	if err != nil {
		return nil, err
	}
	if err := sameStorage(running, n.ing); err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	if err := a.checkLocked(running, n.view, n.ing.JSON); err != nil {
		return nil, fmt.Errorf("ingress: %w", err)
	}
	return n, nil
}

// putInForce takes the websites of n over once Caddy runs it. Requests of the
// old config still find theirs, until OldConfigEnded.
func (a *App) putInForce(n *nextIngress) {
	a.Sites.Swap(n.view)
	a.ingress.set(n.ing, n.text)
}

// OldConfigEnded: Caddy has ended the config before the running one, no
// request uses its websites any more.
func (a *App) OldConfigEnded() { a.Sites.Settle() }

// FirstConfigRuns: Caddy runs the config this gateway started with.
func (a *App) FirstConfigRuns(ctx context.Context) {
	cfg := a.Config()
	if a.first == nil {
		a.log.Info("schild running", "profile", cfg.Profile, "proxy", cfg.Listen.Proxy, "upstream", cfg.Upstream.URL,
			"dashboard", cfg.Listen.Dashboard, "metrics", cfg.Listen.Metrics, "version", buildinfo.String(), "caddy", caddymod.CaddyVersion())
		return
	}
	n := a.first
	a.auditLoaded(ctx, n)
	a.ingress.set(n.ing, n.text)
	a.logIngressRuns(cfg, n.ing)
}

// auditLoaded records the Caddyfile of a load that no command records.
func (a *App) auditLoaded(ctx context.Context, n *nextIngress) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWait)
	defer cancel()
	if err := a.auditCaddyConfig(ctx, n.ing.JSON, auditlog.Origin{}); err != nil {
		a.log.Error("audit log: the applied configuration is not recorded", "source", configSourceCaddyfile, "err", err)
	}
}

func (a *App) logIngressRuns(cfg *config.Site, ing *caddymod.Ingress) {
	var names []string
	for _, s := range ing.Check.Sites {
		names = append(names, s.Name())
	}
	a.log.Info("schild running as ingress", "profile", cfg.Profile, "caddyfile", cfg.Ingress.Caddyfile,
		"storage", ing.StorageRoot, "sites", strings.Join(names, "; "), "dashboard", cfg.Listen.Dashboard, "metrics", cfg.Listen.Metrics,
		"version", buildinfo.String(), "caddy", caddymod.CaddyVersion())
}

// loadThroughCaddy gives Caddy the whole config with n in it. The module
// schild checks n again and puts it in force.
func (a *App) loadThroughCaddy(n *nextIngress, replaces string) error {
	var m map[string]any
	if err := json.Unmarshal(n.ing.JSON, &m); err != nil {
		return err
	}
	cfgJSON, err := withSchild(m, a.opts.ConfigPath, a.settingsFile(), a.dataDir, n.caddyfile(replaces))
	if err != nil {
		return err
	}
	return a.opts.Load(cfgJSON)
}

// withSchild adds to the Caddy config m of the sites what makes it a config of
// schild: the app schild, and the admin API on a socket that only the user of
// schild opens. file is nil without a Caddyfile.
func withSchild(m map[string]any, path string, base map[string]any, dataDir string, file *Caddyfile) ([]byte, error) {
	m["admin"] = map[string]any{
		"listen": "unix/" + control.SocketPath(dataDir) + "|0600",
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
	if file != nil {
		schild["caddyfile"] = file
	}
	apps["schild"] = schild
	return json.Marshal(m)
}

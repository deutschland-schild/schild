package start_checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// checkCaddyfile is the preflight part of ingress mode (ADR-0014): the Caddyfile
// exists, adapts with the stock adapter and every site that reaches a
// backend uses the schild directive. print writes the result (schild
// preflight); otherwise only the error is returned.
func checkCaddyfile(cfg *config.Site, dataDir string, membership *cluster.Membership, print bool) error {
	if !cfg.CaddyIngress() {
		return nil
	}
	ing, note, err := caddy_config.CheckCaddyfileForCommand(cfg, dataDir, membership)
	if print {
		if note != "" {
			fmt.Printf("  NOTE      %s\n", note)
		}
		caddy_config.PrintCaddyfileCheck(os.Stdout, cfg, ing, err)
	}
	if err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	return nil
}

// membershipIn is what the configuration at path says of the group of this gateway, nil
// without one. A schild.yaml says nothing of it.
func membershipIn(path string) (*cluster.Membership, error) {
	var settings json.RawMessage
	if err := config_file.ModuleSettings(path, "cluster", &settings); err != nil {
		return nil, err
	}
	return core.MembershipFromSettings(settings)
}

// localChecks are the notes of `schild preflight` beyond the key check:
// data dir, the lines of the modules and listen addresses (ADR-0014). The error is that of
// modules whose settings in the config at configPath keep schild from starting.
func localChecks(cfg *config.Site, configPath, dataDir string, listener dashboard.Listener) (out []string, err error) {
	if fi, err := os.Stat(dataDir); err != nil || !fi.IsDir() {
		out = append(out, fmt.Sprintf("note      data dir %s does not exist yet (created at start)", dataDir))
	} else {
		out = append(out, fmt.Sprintf("ok        data dir %s", dataDir))
	}
	build := caddymodule.Modules()
	for _, id := range slices.Sorted(maps.Keys(build)) {
		if m, ok := build[id].(modules.HasPreflightLines); ok {
			lines, refused := m.PreflightLines(configPath, os.Getenv)
			out, err = append(out, lines...), errors.Join(err, refused)
		}
	}
	checkListeners := []struct{ name, addr string }{{"metrics", cfg.Listen.Metrics}}
	if listener.Address != "" { // "": a build without the dashboard
		checkListeners = slices.Insert(checkListeners, 0, struct{ name, addr string }{"dashboard", listener.Address})
	}
	if cfg.Listen.Health != "" {
		checkListeners = append(checkListeners, struct{ name, addr string }{"health", cfg.Listen.Health})
	}
	for _, l := range checkListeners {
		_, _, invalid := net.SplitHostPort(l.addr)
		switch {
		case invalid != nil:
			out = append(out, fmt.Sprintf("WARN      %s listen address %q is not host:port", l.name, l.addr))
		case listenaddr.Loopback(l.addr):
			out = append(out, fmt.Sprintf("ok        %s on %s (loopback; reach it with ssh -L)", l.name, l.addr))
		case l.name == "dashboard" && listener.Enabled:
			msg := dashboard.ExposedMsg
			if listener.TLS() {
				msg = dashboard.ExposedTLSMsg
			}
			out = append(out, fmt.Sprintf("WARN      dashboard on %s: %s", l.addr, msg))
		case l.name == "health":
			out = append(out, fmt.Sprintf("ok        health on %s (dedicated readiness listener for load balancers)", l.addr))
		default:
			out = append(out, fmt.Sprintf("WARN      %s on %s is not loopback: make sure only you can reach it", l.name, l.addr))
		}
	}
	return out, err
}

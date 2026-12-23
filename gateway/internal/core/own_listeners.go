package core

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/operator_caddyfile"
)

// Every listener schild opens for itself has an address of its own (ADR-0007): session
// and token routes never share a port, and visitors never share one with the management.
// Some addresses lie in schild.yaml, the others with their modules.

// listenersOfSite are those whose address lies in schild.yaml.
func listenersOfSite(cfg *config.Site) []modules.OwnListener {
	own := []modules.OwnListener{
		{Setting: "listen.metrics", Address: cfg.Listen.Metrics, Opens: true},
		{Setting: "listen.health", Address: cfg.Listen.Health, Opens: true},
	}
	return slices.DeleteFunc(own, withoutAddress)
}

// listenersOfModules are those of the modules in loaded, always in the same order.
func listenersOfModules(loaded map[string]modules.SchildServiceFactory) []modules.OwnListener {
	var own []modules.OwnListener
	for _, id := range slices.Sorted(maps.Keys(loaded)) {
		if m, ok := loaded[id].(modules.HasOwnListener); ok {
			own = append(own, m.OwnListener())
		}
	}
	return slices.DeleteFunc(own, withoutAddress)
}

func withoutAddress(l modules.OwnListener) bool { return l.Address == "" }

// CheckModuleListeners refuses a module whose listener has the address of another
// listener of schild. The ones of schild.yaml are checked against each other with the file.
func CheckModuleListeners(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) error {
	taken := listenersOfSite(cfg)
	for _, l := range listenersOfModules(loaded) {
		for _, other := range taken {
			if sameAddress(l.Address, other.Address) {
				return fmt.Errorf("%s %s equals %s: every listener of schild needs an address of its own, give one of them another port", l.Setting, l.Address, other.Setting)
			}
		}
		taken = append(taken, l)
	}
	return nil
}

// sameAddress also finds one IPv6 address that is written in two ways. With port 0 the
// system picks a free port, so two of them are never the same.
func sameAddress(a, b string) bool {
	if _, port, err := net.SplitHostPort(a); err == nil && port == "0" {
		return false
	}
	x, errA := netip.ParseAddrPort(a)
	y, errB := netip.ParseAddrPort(b)
	return a == b || errA == nil && errB == nil && x == y
}

// CheckWebsitesOfCaddy refuses a config with a website on the address of a module. The
// adapter has seen the modules with their defaults only: their settings lie in Caddy's
// JSON, so this looks at what Caddy really made of it.
func CheckWebsitesOfCaddy(http *caddyhttp.App, loaded map[string]modules.SchildServiceFactory) error {
	cfgJSON, err := caddymodule.ListenConfig(http)
	if err != nil {
		return err
	}
	return checkNoWebsiteOn(listenersOfModules(loaded), cfgJSON)
}

// CheckSiteListeners refuses a website of the adapter on the address of a module. It makes
// the sites from cfg and file (nil: no Caddyfile) once more, so that `schild validate`
// sees it too, which starts nothing. The settings of the modules are the ones they have.
func CheckSiteListeners(cfg *config.Site, dataDir string, file *Caddyfile, loaded map[string]modules.SchildServiceFactory) error {
	var sites []byte
	switch {
	case !cfg.CaddyIngress():
		site, err := upstreamSite(cfg, dataDir, membershipOf(loaded))
		if err != nil {
			return err
		}
		sites = site
	case file != nil:
		ing, err := operator_caddyfile.CheckText(cfg, dataDir, membershipOf(loaded), operator_caddyfile.WithAdditional([]byte(file.Text), file.Additional))
		if err != nil {
			return fmt.Errorf("ingress: %w", err)
		}
		sites = ing.JSON
	default:
		return nil // the operator wrote the sites, and schild does not know them
	}
	return checkNoWebsiteOn(listenersOfModules(loaded), sites)
}

// checkNoWebsiteOn refuses the Caddy config cfgJSON when it has a website on the address
// of a listener in own that opens.
func checkNoWebsiteOn(own []modules.OwnListener, cfgJSON []byte) error {
	for _, l := range own {
		if !l.Opens {
			continue
		}
		site, err := caddymodule.SiteListenerOn(cfgJSON, l.Address)
		if err != nil {
			return fmt.Errorf("%s: %w", l.Setting, err)
		}
		if site != "" {
			return fmt.Errorf("%s %s is also the address of a website (%s): give one of them another port", l.Setting, l.Address, site)
		}
	}
	return nil
}

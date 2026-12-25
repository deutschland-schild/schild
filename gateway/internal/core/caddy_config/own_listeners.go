package caddy_config

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Every listener schild opens for itself has an address of its own (ADR-0007): session
// and token routes never share a port, and visitors never share one with the management.
// One address is a setting of the gateway, the others lie with their modules.

// listenersOfGateway are those of the gateway itself.
func listenersOfGateway(s gateway_settings.GatewaySettings) []modules.OwnListener {
	own := []modules.OwnListener{
		{Setting: "health_listen", Address: s.HealthListen, Opens: true},
	}
	return slices.DeleteFunc(own, withoutAddress)
}

// listenersOfModules are those of the modules in loaded, always in the same order.
func listenersOfModules(loaded map[string]modules.SchildServiceFactory) []modules.OwnListener {
	var own []modules.OwnListener
	for _, id := range slices.Sorted(maps.Keys(loaded)) {
		if m, ok := loaded[id].(modules.ProvidesOwnListener); ok {
			own = append(own, m.OwnListener())
		}
	}
	return slices.DeleteFunc(own, withoutAddress)
}

func withoutAddress(l modules.OwnListener) bool { return l.Address == "" }

// CheckModuleListeners refuses a module whose listener has the address of another
// listener of schild.
func CheckModuleListeners(settings gateway_settings.GatewaySettings, loaded map[string]modules.SchildServiceFactory) error {
	taken := listenersOfGateway(settings)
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
	cfgJSON, err := ListenConfig(http)
	if err != nil {
		return err
	}
	return checkNoWebsiteOn(listenersOfModules(loaded), cfgJSON)
}

// CheckSites checks the sites of the adapter once more where the modules have the settings
// of Caddy's JSON: as the adapter does it, and that no website has the address of a module.
// It makes them anew from file (nil: no Caddyfile), so that `schild validate`
// sees a refusal too, which starts nothing.
func (f ConfigFor) CheckSites(file *Caddyfile) error {
	if file == nil {
		return nil // the operator wrote the sites, and schild does not know them
	}
	n, err := f.CheckCaddyfile([]byte(file.Text), file.SiteBlocksOfModules)
	if err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	return checkNoWebsiteOn(listenersOfModules(f.Loaded), n.Ingress.JSON)
}

// checkNoWebsiteOn refuses the Caddy config cfgJSON when it has a website on the address
// of a listener in own that opens.
func checkNoWebsiteOn(own []modules.OwnListener, cfgJSON []byte) error {
	for _, l := range own {
		if !l.Opens {
			continue
		}
		site, err := SiteListenerOn(cfgJSON, l.Address)
		if err != nil {
			return fmt.Errorf("%s: %w", l.Setting, err)
		}
		if site != "" {
			return fmt.Errorf("%s %s is also the address of a website (%s): give one of them another port", l.Setting, l.Address, site)
		}
	}
	return nil
}

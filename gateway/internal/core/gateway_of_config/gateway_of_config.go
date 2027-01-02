// Package gateway_of_config is how the Caddy modules of a config find the gateway that
// works for it: the handler and the wrapper around the connections, and the storage of a
// group. The app module schild (gateway/caddyplugin) puts it there and keeps the gateway
// over a reload, so a second config never makes a second one or resets counters.
package gateway_of_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/core/modules"
)

// Gateway is the gateway of a config for the Caddy modules of that config. The app
// module schild sets the fields in its Start and then closes Started. Caddy
// starts its apps in random order, so the HTTP app may be there first: read
// the fields after Started only.
type Gateway struct {
	Started chan struct{}
	// HotPath takes the requests of this config; nil: the start failed.
	HotPath modules.TakesRequests
	// Modules are those of this config, for a Caddy module of a feature that needs the service
	// of its own one.
	Modules modules.BuiltModules

	// OwnSites is set when the operator wrote the sites for a Caddy of his own (gateway/
	// caddyplugin). Schild does not read them: a site block is the website it names
	// (NameWebsite), and all others are one website. It holds before Started already.
	OwnSites bool

	namedWebsites []string // sorted
}

// NameWebsite says that a site of an operator with OwnSites is the website name. The handlers
// of a config call it in their Provision, which Caddy runs one after the other and before it
// starts anything: NamedWebsites is complete at the start of the apps.
func (g *Gateway) NameWebsite(name string) error {
	if err := websites.CheckName(name); err != nil {
		return err
	}
	if at, known := slices.BinarySearch(g.namedWebsites, name); !known {
		g.namedWebsites = slices.Insert(g.namedWebsites, at, name)
	}
	return nil
}

// NamedWebsites are the names of the websites of this config, each once and sorted: Caddy
// provisions its servers in any order.
func (g *Gateway) NamedWebsites() []string { return g.namedWebsites }

// SiteHandler is a handler `schild` in the sites of a config.
type SiteHandler interface {
	// WebsiteOfSite is the website its requests count for, "" when it has no name: then it is
	// websites.DefaultID with OwnSites.
	WebsiteOfSite() string
	// LabelOfSite is the display name written for the website, "" without one.
	LabelOfSite() string
	// CountFor has the requests count for website from now on. For a handler without a name.
	CountFor(website string)
	// SiteBlock returns the per-site settings in `schild { ... }` (other than name and label) as JSON
	// for WebsitesOfConfig.SchildBlocks, or nil when none are set.
	SiteBlock() json.RawMessage
}

// GatewayProvider is implemented by the app module `schild` of gateway/caddyplugin,
// where the other Caddy modules of a config find the gateway.
type GatewayProvider interface {
	// Acquire returns the gateway of the config. It starts nothing.
	Acquire() (*Gateway, error)
}

// providerModule is the module ID of that app module.
const providerModule = "schild"

// standIn takes the place of the app module schild while a Caddyfile is checked alone, and
// in tests. nil in a gateway.
var standIn *Gateway

// UseAsStandIn gives every config that is provisioned the gateway g, until end is called.
func (g *Gateway) UseAsStandIn() (end func()) {
	before := standIn
	standIn = g
	return func() { standIn = before }
}

// WithoutGateway runs f, in which the directive `schild` is satisfied by a gateway
// that never starts. A check of the Caddyfile alone has no database
// and no app schild.
func WithoutGateway(f func() error) error {
	defer new(Gateway).UseAsStandIn()()
	return f()
}

// ForSite is the gateway for a site with the directive `schild`. The app
// module schild need not be in the config: Caddy loads it then.
func ForSite(ctx caddy.Context) (*Gateway, error) {
	if standIn != nil {
		return standIn, nil
	}
	if _, err := caddy.GetModule(providerModule); err != nil {
		return nil, errors.New("schild: this Caddy has no app module schild: build it with github.com/deutschland-schild/schild/gateway/caddyplugin/standard, or run schild(1)")
	}
	if len(ctx.Modules()) == 0 { // Provision called by hand, ctx.App would panic
		return nil, errors.New("schild: no config to load the app module schild from")
	}
	mod, err := ctx.App(providerModule)
	if err != nil {
		return nil, fmt.Errorf("schild: loading the app module schild: %w", err)
	}
	return acquire(mod)
}

// IfConfigured is the gateway of the config of ctx; nil when the config
// has no app schild.
func IfConfigured(ctx caddy.Context) (*Gateway, error) {
	if standIn != nil {
		return standIn, nil
	}
	mod, err := ctx.AppIfConfigured(providerModule)
	if errors.Is(err, caddy.ErrNotConfigured) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return acquire(mod)
}

func acquire(mod any) (*Gateway, error) {
	p, ok := mod.(GatewayProvider)
	if !ok {
		return nil, fmt.Errorf("schild: the app module schild is another one (%T)", mod)
	}
	return p.Acquire()
}

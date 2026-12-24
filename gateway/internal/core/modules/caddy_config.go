package modules

import (
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
)

// ChangesCaddyConfig is a SchildServiceFactory that sets its own part of the config of
// Caddy, such as the storage of the certificates.
//
// A config is made in the process of the command (`schild run`, `schild reload`) and once
// more in the gateway, which refuses it when the two differ. So the change depends on the
// config, the settings of the module and those of schild.yaml only, and is the same every
// time.
//
// It sees the config that Caddy's adapter made of the Caddyfile, or the one site without a
// Caddyfile. The admin API and the app schild are not in it: the core sets them last. The
// hook is not called for a config whose sites the operator wrote in the JSON of Caddy.
type ChangesCaddyConfig interface {
	// ChangeCaddyConfig changes next. An error refuses the config.
	ChangeCaddyConfig(next map[string]any, of CaddyConfigFor) error
}

// ChecksCaddyConfig is a SchildServiceFactory that refuses a config of Caddy. Every module
// has made its changes before the first one checks (ChangesCaddyConfig), so a check sees
// the config as it will run, whatever the order of the modules.
type ChecksCaddyConfig interface {
	// CheckCaddyConfig looks at next and changes nothing. running is the config that next
	// takes the place of. It is nil where next is checked on its own: at a start, and in
	// the process of a command. A reload does both, so a module is asked more than once
	// for the same config.
	//
	// An error refuses the config. The report has a line for each error of an errors.Join.
	// Warnings are for the operator: the command prints them, and the gateway logs those
	// that a check returns next to a running config.
	CheckCaddyConfig(next, running []byte, of CaddyConfigFor) (warnings []string, err error)
}

// ChecksUnknownSites is a SchildServiceFactory that can refuse a reload to a config whose
// sites the operator wrote in the JSON of Caddy, for a Caddy built with the plugin. Schild
// does not know these sites, so ChangesCaddyConfig and ChecksCaddyConfig are not asked.
type ChecksUnknownSites interface {
	// CheckUnknownSites refuses the config with an error. of has the running websites and
	// not those of the config.
	CheckUnknownSites(of CaddyConfigFor) error
}

// CaddyConfigFor says for which gateway a config of Caddy is made: what the rules of the
// modules need and the JSON does not say.
type CaddyConfigFor struct {
	// Site are the settings of schild.yaml. Site.CaddyIngress tells a config from a
	// Caddyfile from the one site in front of upstream.url.
	Site *config.Site
	// DataDir is where the gateway has its schild.db.
	DataDir string
	// Websites are those of the config, RunningWebsites those that run. Only a check of a
	// Caddyfile has them. Websites is nil when the Caddyfile gives none: the core refuses
	// it then, after the checks. RunningWebsites is nil together with running.
	Websites, RunningWebsites *sites.View
}

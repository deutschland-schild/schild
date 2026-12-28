package modules

import (
	"context"
	"log/slog"
	"time"
)

// SchildServiceFactory builds the service of one feature. It is the Caddy module
// of the feature: its package caddymodule registers it as schild.<name>, and the
// Caddy app schild loads it as its guest, with every config anew, a reload
// included. Building and running are two objects, because a config can still be
// refused after its services were built.
//
// A module works after four steps. The core takes each one with every module before it
// begins the next, and Build, Connect and Load can refuse the config:
//
//	Build     make the service from its settings
//	Connect   look up the modules it needs (ConnectsToOthers)
//	Load      read what it has stored (LoadsStoredState)
//	Start     begin background work, open listeners
type SchildServiceFactory interface {
	// Build makes the service from its settings. It knows no other module, and it
	// starts nothing: the config may still be refused, and at a reload the instance of
	// the config before is the one that works. An error refuses the config.
	//
	// What the feature has stored is for Load. Who needs a stored value here already reads
	// it with storage.OpenForReading.
	//
	// What has to outlive a reload, such as a count of wrong passwords, the
	// module takes from a state_pool.StatePool. Keep that small, everything else is
	// made anew.
	Build(ctx context.Context, c SchildCore) (SchildService, error)
}

// SchildService is a feature at work for one config. During a reload two configs
// have one.
type SchildService interface {
	// StartSlot and StopSlot say when the service starts and stops among the others. They
	// give the same answer for the whole config. The core orders the modules by nothing
	// else, and refuses a service that names no slot.
	StartSlot() StartSlot
	StopSlot() StopSlot
	// Start starts the background work and the listeners, when Caddy has
	// started the whole config. The instance of the config before still runs.
	Start()
	// Stop ends what Start started. Requests that are on their way may still
	// use the instance after it.
	Stop()
}

// LoadsStoredState is a service that reads what it has stored before it starts.
type LoadsStoredState interface {
	// Load is called once for each config, after Connect of every module and before
	// Start of any, in the order of the StartSlots. It reads what the service has stored
	// into memory. It may call the modules found in Connect, but only one of an earlier slot
	// has loaded already. A state that
	// comes out of a state_pool.StatePool at a reload is loaded already: Load reads
	// nothing again.
	//
	// An error refuses the config: a start ends with it, and at a reload the config
	// before stays in force. Such a service never comes to Start and Stop, so what Load
	// opens is closed through SchildCore.AtConfigEnd.
	Load(ctx context.Context) error
}

// GatewayIdentity tells the gateways of one process apart. Tests run several, and a reload
// keeps the one it has.
type GatewayIdentity struct{ _ byte } // not empty: two pointers to nothing may be equal

// SchildCore is what a service gets from the gateway.
type SchildCore struct {
	// Gateway is the same through every reload. A StatePool finds the state by it.
	Gateway *GatewayIdentity
	// Websites are those of the config that runs. While a config is built they are still
	// those of the config before.
	Websites func() *WebsitesOfConfig
	// NodeName is the name of this gateway in the dashboard and the logs. In a group a member
	// can have a name of its own there.
	NodeName string
	// Profile is production or test, for display. What it means for blocking says GatewayMode.
	Profile string
	// GatewayMode is whether the gateway blocks: config.ModeAutoblock, or config.ModeObserve
	// with the profile test. Like NodeName and Profile it holds until the gateway ends.
	GatewayMode string
	// DataDir is where the gateway keeps its databases, also when the environment says so.
	DataDir string
	// Caddyfile is the Caddyfile this gateway runs.
	Caddyfile RunningCaddyfile
	// OwnSites: the operator wrote the sites for a Caddy of his own, and schild does not know
	// them, only the names some of them have and the hosts of these. Otherwise they come from the Caddyfile that schild loads.
	OwnSites bool
	// CaddyfilePath is that Caddyfile, "" with OwnSites.
	CaddyfilePath string
	// Proxies are the ones in front, of the config the module was made for. With OwnSites it
	// is empty, and Caddy knows them.
	Proxies ProxiesInFront
	// SettingsJSON are the settings of the config that runs, of the gateway and all modules:
	// apps.schild without the Caddyfile. The same settings give the same text.
	SettingsJSON func() []byte
	// SitesDigest is a hash of the rest of the config that runs: the sites and the options of
	// Caddy, without what belongs to the one server. It tells whether two gateways have the same,
	// and shows none of it. "" with OwnSites, and before the first config runs.
	SitesDigest func() string
	// NoListeners: a module opens none of its own (tests).
	NoListeners bool
	Log         *slog.Logger
	// Started is when the gateway started, before its first config.
	Started time.Time
	// AtConfigEnd has f run when the config has ended or was refused, after the
	// gateway if it ends too. For a StatePool, and for what Build or Load has to open, such
	// as a port: a config that is refused never comes to Stop.
	AtConfigEnd func(f func() error)
	// CaddyStorage is the directory where Caddy keeps its certificates.
	CaddyStorage func() string
	// EndProcess ends the process as SIGTERM does. It returns at once.
	EndProcess func()
}

// Package modules is what the core and its modules know of each other
// (RFC-0153). A module is a feature that a build can leave out; the core
// imports none.
package modules

import (
	"context"
	"log/slog"
	"net"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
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
	// What the feature has stored is for Load. TEMPORARY: some modules still read it
	// here, until the steps of RFC-0174 have moved them.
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
	// Start of any. It reads what the service has stored into memory. It may call the
	// modules found in Connect, but another one may not have loaded yet. A state that
	// comes out of a state_pool.StatePool at a reload is loaded already: Load reads
	// nothing again.
	//
	// An error refuses the config: a start ends with it, and at a reload the config
	// before stays in force. Such a service never comes to Start and Stop, so what Load
	// opens is closed through SchildCore.AtConfigEnd.
	Load(ctx context.Context) error
}

// SchildCore is what a service gets from the gateway.
type SchildCore struct {
	Store   *store.Store
	Audit   *auditlog.Log
	Events  *eventlog.Log
	Sites   *sites.Registry
	Metrics *metrics.Metrics
	DataDir string // storage.path
	// InGroup: this gateway is one of a group (ADR-0010).
	InGroup bool
	// GroupHashKey is the key for hashes that the gateways of a group compare
	// with each other, nil without a group.
	GroupHashKey *[16]byte
	// Caddyfile is the Caddyfile this gateway runs.
	Caddyfile RunningCaddyfile
	// Config are the settings of the config the module was made for, with the
	// changes made in the dashboard since.
	Config func() *config.Site
	// Listen opens a TCP listener on an address the config before may still
	// listen on. nil: this gateway opens none (tests).
	Listen func(addr string) (net.Listener, error)
	Log    *slog.Logger
	// Started is when the gateway started, before its first config.
	Started time.Time
	// Loop runs f in the background until stop is called, which waits for it,
	// or the gateway stops. After a panic, which is logged, f starts again.
	Loop func(name string, f func(ctx context.Context)) (stop func())
	// BotsNow is the clock for the age of the published address ranges of bots.
	// nil: time.Now. Tests set it to the day of the ranges in the build.
	BotsNow func() time.Time
	// AtConfigEnd has f run when the config has ended or was refused, after the
	// gateway if it ends too. For a StatePool, and for what Build or Load has to open, such
	// as a port: a config that is refused never comes to Stop.
	AtConfigEnd func(f func() error)
	ForIntegrationAPI
	ForWAF        ForWAF
	ForBehaviour  ForBehaviour
	ForMonitoring ForMonitoring
	ForAgentAPI   ForAgentAPI
	// ForDashboard is a function because the core is made for many calls, and only
	// the build of the dashboard needs all of this.
	ForDashboard func() ForDashboard
}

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
type SchildServiceFactory interface {
	// Build makes the service for a config, and loads what the feature has
	// stored. It starts nothing: the config may still be refused, and at a
	// reload the instance of the config before is the one that works. An error
	// refuses the config.
	//
	// What has to outlive a reload, such as a count of wrong passwords, the
	// module takes from a state_pool.StatePool. Keep that small, everything else is
	// made anew.
	Build(ctx context.Context, c SchildCore) (SchildService, error)
}

// SchildService is a feature at work for one config. During a reload two configs
// have one.
type SchildService interface {
	// Start starts the background work and the listeners, when Caddy has
	// started the whole config. The instance of the config before still runs.
	Start()
	// Stop ends what Start started. Requests that are on their way may still
	// use the instance after it.
	Stop()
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
	// GroupRoutes returns the records of the routes of the group, nil without a
	// group and before it runs: call it when they are needed, not in Build.
	GroupRoutes func() GroupRoutes
	// GroupRecords is GroupRoutes for the records of the other classes.
	GroupRecords func() GroupRecords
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
	// gateway if it ends too. For a StatePool, and for what Build has to open, such as a
	// port: a config that is refused never comes to Stop.
	AtConfigEnd func(f func() error)
	// Services are those of the same config, for All and Find.
	Services func() []SchildService
	ForIntegrationAPI
	ForWAF        ForWAF
	ForBehaviour  ForBehaviour
	ForMonitoring ForMonitoring
	ForAgentAPI   ForAgentAPI
	// ForDashboard is a function because the core is made for many calls, and only
	// the build of the dashboard needs all of this.
	ForDashboard func() ForDashboard
	ForCluster   ForCluster
}

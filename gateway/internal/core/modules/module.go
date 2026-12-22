// Package modules is what the core and its modules know of each other
// (RFC-0153). A module is a feature that a build can leave out; the core
// imports none.
package modules

import (
	"context"
	"log/slog"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// Module is a feature of the build. Its package caddymodule registers it with
// Caddy as schild.<name>, and package caddyplugin finds it there.
type Module interface {
	// New makes the feature for a gateway that is about to start, and loads
	// what the feature has stored. It opens no listener. An error stops the
	// gateway from starting.
	New(ctx context.Context, c Core) (Running, error)
}

// Running is a module in a gateway. It lives as long as the gateway: a reload
// of the config does not stop it.
type Running interface {
	Start()
	Stop()
}

// Core is what a module gets from the gateway.
type Core struct {
	Store   *store.Store
	Audit   *auditlog.Log
	Events  *eventlog.Log
	Sites   *sites.Registry
	Metrics *metrics.Metrics
	DataDir string              // storage.path
	Config  func() *config.Site // the settings that run now
	Log     *slog.Logger
	// Running are the modules of this gateway, for All and Find.
	Running func() []Running
	ForIntegrationAPI
}

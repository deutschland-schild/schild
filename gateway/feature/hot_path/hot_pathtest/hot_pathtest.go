// Package hot_pathtest is what the tests of others need of the hot path (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package hot_pathtest

import (
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/impl/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/impl/no_backend_without_schild"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/impl/request_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// HotPathService is the service of the module.
type HotPathService = impl.HotPathService

// NewHotPathService works with the gate of state.
func NewHotPathService(settings config.HotPathConfig, state *HotPathState, resolver *clientip.Resolver) *HotPathService {
	return impl.NewHotPathService(settings, state, resolver)
}

// HotPathState is the gate and the open connections, and outlives a reload.
type HotPathState = impl.HotPathState

// Gate takes the requests of the websites.
type Gate = request_path.Gate

// GateSettings are what a gate works by.
type GateSettings = request_path.Settings

// NewGate makes a gate without a module.
func NewGate(settings GateSettings) *Gate {
	return request_path.New(settings)
}

// NoGateModules is what a gate asks in a build without any of its modules.
func NoGateModules() request_path.Modules {
	return request_path.NoModules()
}

// ReadyPath answers whether the gateway is ready.
const ReadyPath = request_path.ReadyPath

// ConnectionLimiter counts and limits the open connections.
type ConnectionLimiter = connlimit.Limiter

// ConnectionLimiterOptions are the options of a ConnectionLimiter.
type ConnectionLimiterOptions = connlimit.Options

// NewConnectionLimiter has no connection yet.
func NewConnectionLimiter(options ConnectionLimiterOptions) *ConnectionLimiter {
	return connlimit.New(options)
}

// FindBackendsWithoutSchild looks for site blocks in a config of Caddy that reach a backend without
// schild.
func FindBackendsWithoutSchild(caddyConfig []byte) (no_backend_without_schild.Findings, error) {
	return no_backend_without_schild.CheckConfig(caddyConfig)
}

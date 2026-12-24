package caddymodule

import (
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
)

// bind makes g the gate of every config this test loads.
func bind(t testing.TB, g *gate.Gate) {
	t.Helper()
	bindGateway(t, g, connlimit.New(connlimit.Options{}))
}

func bindGateway(t testing.TB, g *gate.Gate, l *connlimit.Limiter) {
	t.Helper()
	if standIn != nil {
		t.Fatal("another gate is bound")
	}
	standIn = &Gateway{Started: make(chan struct{}), Gate: g, Conns: l}
	close(standIn.Started)
	t.Cleanup(func() { standIn = nil })
}

// Start loads the proxy-mode config into the embedded Caddy (non-blocking).
func Start(o Options) error {
	cfg, err := BuildConfig(o)
	if err != nil {
		return err
	}
	return Load(cfg)
}

// Load loads a Caddy JSON config into the embedded Caddy. A second one
// replaces it; its handlers use the same bound gate.
func Load(cfg []byte) error { return caddy.Load(cfg, true) }

// Stop stops the embedded Caddy gracefully.
func Stop() error { return caddy.Stop() }

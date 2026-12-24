// Package embedded_caddy runs configs of Caddy in a test, with one gate behind all of them
// and no gateway.
package embedded_caddy

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/gate"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// Bind makes g the gate of every config this test loads.
func Bind(t testing.TB, g *gate.Gate) {
	t.Helper()
	BindGateway(t, g, connlimit.New(connlimit.Options{}))
}

// BindGateway is Bind with the limiter l.
func BindGateway(t testing.TB, g *gate.Gate, l *connlimit.Limiter) {
	t.Helper()
	if IsBound() {
		t.Fatal("another gate is bound")
	}
	gateway := &gateway_of_config.Gateway{Started: make(chan struct{}), HotPath: impl.NewHotPathService(modules.SchildCore{}, &impl.HotPathState{Gate: g, Connections: l})}
	close(gateway.Started)
	t.Cleanup(gateway_of_config.UseStandIn(gateway))
}

// Load loads a Caddy JSON config into the embedded Caddy. A second one
// replaces it; its handlers use the same bound gate.
func Load(cfg []byte) error { return caddy.Load(cfg, true) }

// IsBound reports whether every config gets the same gateway.
func IsBound() bool {
	g, err := gateway_of_config.IfConfigured(caddy.Context{})
	return err == nil && g != nil
}

// Stop stops the embedded Caddy gracefully.
func Stop() error { return caddy.Stop() }

// RequestsSettled returns the request counter of the last hour once it has
// reached atLeast and stands still. schild counts a request after its response
// is written, so a client can be ahead of the counter.
func RequestsSettled(t testing.TB, g *gate.Gate, atLeast int64) int64 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	last := int64(-1)
	for {
		n := g.Counters.Rolling.Sum(stats.Requests, time.Hour, time.Now())
		if n >= atLeast && n == last {
			return n
		}
		if time.Now().After(deadline) {
			t.Fatalf("request counter at %d, want at least %d", n, atLeast)
		}
		last = n
		time.Sleep(25 * time.Millisecond)
	}
}

// NewGate is a gate that blocks what the CRS finds, and is in service.
func NewGate(t testing.TB) *gate.Gate {
	t.Helper()
	inst, err := engine.Build(engine.Config{CRS: true, ParanoiaLevel: 1, AnomalyThreshold: 5})
	if err != nil {
		t.Fatal(err)
	}
	res, _ := clientip.New([]string{"127.0.0.1/32", "::1/128"}, nil)
	g := gate.New(gate.Settings{Mode: decide.ModeAutoblock, EvalTimeout: 2 * time.Second, Resolver: res})
	g.UseModules(gate.Modules{Allowlist: allowlist.NewAllowlistState(), WAF: Blocking{inst}})
	g.Counters = stats.NewCounters()
	g.SetReady(true)
	return g
}

// Dir is t.TempDir for tests that load Caddy with a storage folder
// in it: Caddy's TLS app cleans its storage in a goroutine that Stop does
// not wait for, and it may still hold a lock file in the folder while the
// test ends (TempDir cleanup: "directory not empty", evening measurement
// 2026-10-29 6). The cleanup retries the removal for a few seconds.
func Dir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "schild-caddymod-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var err error
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if err = os.RemoveAll(dir); err == nil {
				return
			}
		}
		t.Errorf("remove %s: %v", dir, err)
	})
	return dir
}

// WriteFile writes a file below dir and returns its path.
func WriteFile(t testing.TB, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Blocking is the module schild.waf with one instance and every repository in
// block.
type Blocking struct{ Rules *engine.Instance }

// Instance is the instance that was given.
func (b Blocking) Instance() waf.Instance { return b.Rules }

// Effect is a block for every repository.
func (Blocking) Effect(_ string, _ rules.Repository, _ int, mode string, now time.Time) rules.Rule {
	return rules.Compute(rules.Input{Mode: mode, State: rules.StateBlock, Origin: rules.OriginRelease, Now: now.Unix()})
}

// Port is the port of addr.
func Port(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// Served is the answer to a request of Fetch.
type Served struct {
	Status int
	Body   string
	Header http.Header
}

// Fetch sends a request as a browser does, and again while Caddy starts.
func Fetch(t testing.TB, c *http.Client, url, host string, hdr map[string]string) Served {
	t.Helper()
	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequest("GET", url, nil)
		req.Host = host
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
		req.Header.Set("Accept", "text/html")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err = c.Do(req)
		if err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return Served{resp.StatusCode, string(b), resp.Header}
}

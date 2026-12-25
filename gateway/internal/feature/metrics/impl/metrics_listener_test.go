package impl_test

import (
	"bytes"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/impl"
)

// An address beyond this host is served, and the log warns: everybody who reaches it reads
// the numbers.
func TestListenerWarnsBeyondLoopback(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "0.0.0.0"} {
		_, port, _ := net.SplitHostPort(testport.Free(t))
		var log bytes.Buffer
		var atEnd []func() error
		core := modules.SchildCore{Log: slog.New(slog.NewTextHandler(&log, nil)), AtConfigEnd: func(f func() error) { atEnd = append(atEnd, f) }}
		s := impl.NewMetricsService(config.MetricsConfig{Listen: net.JoinHostPort(host, port)}, core, impl.NewMetricsState())
		if err := s.Load(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.Start()
		resp, err := http.Get("http://127.0.0.1:" + port + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", host, resp.StatusCode)
		}
		if warned := strings.Contains(log.String(), "not on loopback"); warned != (host != "127.0.0.1") {
			t.Errorf("%s: log %q", host, log.String())
		}
		s.Stop()
		for _, f := range atEnd {
			if err := f(); err != nil {
				t.Error(err)
			}
		}
	}
}

// A listener on every interface needs a word of the operator (ADR-0007).
func TestCheckListener(t *testing.T) {
	const name = "SCHILD_METRICS_ANY_INTERFACE"
	for _, env := range []string{"", "1"} {
		t.Setenv(name, env)
		for addr, everywhere := range map[string]bool{"0.0.0.0:9101": true, ":9101": true, "[::]:9101": true, "127.0.0.1:9101": false, "192.0.2.1:9101": false} {
			err := impl.CheckListener(addr)
			if refused := everywhere && env == ""; (err != nil) != refused || refused && !(strings.Contains(err.Error(), "127.0.0.1") && strings.Contains(err.Error(), name+"=1")) {
				t.Errorf("%s with %q: %v", addr, env, err)
			}
		}
	}
}

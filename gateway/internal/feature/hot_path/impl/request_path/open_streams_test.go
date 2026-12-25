package request_path

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/recheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
)

const webSocketHandshake = "GET /app/key HTTP/1.1\r\nHost: shop.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n"

// streamCounts are the open streams of shop, those on a replaced config, and those a
// reload ended.
func streamCounts(g *Gate) [3]float64 {
	return [3]float64{testutil.ToFloat64(g.Metrics.StreamsOpen.WithLabelValues("shop")),
		testutil.ToFloat64(g.Metrics.StreamsOnReplacedConfig.WithLabelValues("shop")),
		testutil.ToFloat64(g.Metrics.StreamsEndedByReload.WithLabelValues("shop"))}
}

func waitForStreams(t *testing.T, g *Gate, want [3]float64) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); streamCounts(g) != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("open, on a replaced config, ended by a reload: %v, want %v", streamCounts(g), want)
		}
	}
}

func gateWithStreams(t *testing.T) *Gate {
	g := newEnv(t, "autoblock").g
	g.Metrics = metrics.NewMetrics()
	g.Attribution.WebsiteOfHost = func(string) string { return "shop" }
	return g
}

// A WebSocket is counted from its handshake to its end. A reload moves it to the replaced
// config, and an end by the client is none by the reload.
func TestOpenStreamsAreCounted(t *testing.T) {
	g := gateWithStreams(t)
	status, conn, br := exchange(t, g, tunnelBackend(t).URL, webSocketHandshake)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", status)
	}
	waitForStreams(t, g, [3]float64{1, 0, 0})
	g.UseModules(g.Modules())
	waitForStreams(t, g, [3]float64{1, 1, 0})
	g.UseModules(g.Modules())
	waitForStreams(t, g, [3]float64{1, 1, 0})
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "tunnel:ping\n" {
		t.Fatalf("%q %v", line, err)
	}
	_ = conn.Close()
	waitForStreams(t, g, [3]float64{0, 0, 0})
}

// A request that asks for no WebSocket, and a handshake that fails, are no stream.
func TestNoStreamWithoutAHandshake(t *testing.T) {
	g := gateWithStreams(t)
	refuses := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n := streamCounts(g)[0]; n != 0 {
			t.Errorf("%v streams are open", n)
		}
		http.Error(w, "no", http.StatusForbidden)
		if n := streamCounts(g)[0]; n != 0 {
			t.Errorf("%v streams are open after the answer", n)
		}
	})
	for _, upgrade := range []string{"", "websocket", "h2c"} {
		r := httptest.NewRequest(http.MethodGet, "http://shop.test/", nil)
		if upgrade != "" {
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", upgrade)
		}
		g.Serve(httptest.NewRecorder(), r, refuses)
	}
	waitForStreams(t, g, [3]float64{0, 0, 0})
}

// The proxy ends a stream on a replaced config with "going away". On the config that runs
// the same frame comes from the application.
func TestStreamsThatAReloadEnded(t *testing.T) {
	for _, c := range []struct {
		name            string
		extendedConnect bool // over HTTP/2
		reload          bool
		want            [3]float64
	}{
		{"after a reload", false, true, [3]float64{0, 0, 1}},
		{"without a reload", false, false, [3]float64{0, 0, 0}},
		{"after a reload, HTTP/2", true, true, [3]float64{0, 0, 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := gateWithStreams(t)
			proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var client io.Writer = w
				if c.extendedConnect {
					w.WriteHeader(http.StatusOK)
				} else {
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					client = conn
				}
				if got := streamCounts(g); got != [3]float64{1, 0, 0} {
					t.Errorf("after the handshake: %v", got)
				}
				if c.reload {
					g.UseModules(g.Modules())
				}
				_, _ = client.Write(bytes.Clone(goingAway[:]))
			})
			if c.extendedConnect {
				r := httptest.NewRequest(http.MethodConnect, "http://shop.test/", nil)
				r.ProtoMajor, r.ProtoMinor, r.Proto = 2, 0, "HTTP/2.0"
				r.Header[":protocol"] = []string{"websocket"}
				forwardOnly(g, httptest.NewRecorder(), r, proxy)
			} else {
				front := httptest.NewServer(g.Handler(proxy))
				defer front.Close()
				client, err := http.NewRequest(http.MethodGet, front.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				client.Header.Set("Connection", "Upgrade")
				client.Header.Set("Upgrade", "websocket")
				if resp, err := http.DefaultClient.Do(client); err == nil {
					_ = resp.Body.Close()
				}
			}
			waitForStreams(t, g, c.want)
		})
	}
}

// A request that passes two schild handlers is one stream.
func TestAStreamCountsOncePerRequest(t *testing.T) {
	g := gateWithStreams(t)
	st := recheck.NewRecheck()
	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if got := streamCounts(g); got != [3]float64{1, 0, 0} {
			t.Errorf("with two handlers: %v", got)
		}
	})
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.ServeChecked(w, r, backend, st) })
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.ServeChecked(w, r, inner, st) }))
	defer front.Close()
	r, err := http.NewRequest(http.MethodGet, front.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	if resp, err := http.DefaultClient.Do(r); err == nil {
		_ = resp.Body.Close()
	}
	waitForStreams(t, g, [3]float64{0, 0, 0})
}

// forwardOnly hands r to next without the rules.
func forwardOnly(g *Gate, w http.ResponseWriter, r *http.Request, next http.Handler) {
	g.forward(r, next, g.start(w, r, g.settings.Load(), nil, ""))
}

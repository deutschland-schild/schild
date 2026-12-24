package gate

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	bots_config "github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
	bots "github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

type noChallenge struct{}

func (noChallenge) Endpoint(*http.Request, modules.GuardRequest) *modules.GuardAnswer { return nil }
func (noChallenge) Challenge(*http.Request, humancheck.HumanCheckRequest) *modules.GuardAnswer {
	return nil
}

func benchMonitor(b *testing.B, g *Gate, eng *bots.BotDetector, withRing bool) {
	cfg := impl.MonitorConfig{StoragePath: b.TempDir(), Log: quiet}
	if withRing {
		r, err := request_ring.NewRequestRing(request_ring.RequestRingConfig{StoragePath: cfg.StoragePath, RawPath: func(string) bool { return true }})
		if err != nil {
			b.Fatal(err)
		}
		r.Start(context.Background())
		b.Cleanup(func() { _ = r.Close() })
		cfg.RequestRing = r
	}
	m, err := impl.NewMonitor(cfg, time.Now())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = m.Close() })
	m.UseBots(eng)
	alsoUse(g, Modules{Monitoring: m})
}

// BenchmarkGateMonitoring measures what counting adds to a request that passes:
// nothing, the numbers, and the numbers with the request ring. A module that
// asks for good bots makes the gate classify the User-Agent as well.
func BenchmarkGateMonitoring(b *testing.B) {
	for _, bm := range []struct {
		name          string
		monitor, ring bool
		ua            string
	}{
		{name: "off", ua: uaFirefox},
		{name: "numbers", monitor: true, ua: uaFirefox},
		{name: "numbers_bot", monitor: true, ua: uaGooglebot},
		{name: "numbers_ring", monitor: true, ring: true, ua: uaFirefox},
	} {
		b.Run(bm.name, func(b *testing.B) {
			res, _ := clientip.New(nil, nil)
			g := New(Settings{Mode: decide.ModeAutoblock, EvalTimeout: time.Second, Resolver: res})
			g.RulesOff = func() bool { return true }
			g.SetReady(true)
			g.siteID = func(string) string { return "shop.example" }
			g.Counters = stats.NewCounters()
			eng, err := bots.NewBotDetector(bots_config.BotsConfig{}, nil)
			if err != nil {
				b.Fatal(err)
			}
			alsoUse(g, Modules{HumanCheck: noChallenge{}, Bots: eng})
			if bm.monitor {
				benchMonitor(b, g, eng, bm.ring)
			}
			h := g.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
			do := func() int {
				req := httptest.NewRequest("GET", "/blog/hello-world/?page=2", nil)
				req.RemoteAddr = "203.0.113.7:4444"
				req.Header.Set("User-Agent", bm.ua)
				req.Header.Set("Accept", "text/html")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				return w.Code
			}
			if got := do(); got != 200 {
				b.Fatalf("status %d", got)
			}
			b.ReportAllocs()
			for b.Loop() {
				do()
			}
		})
	}
}

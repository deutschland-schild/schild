package impl

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	bots_config "github.com/deutschland-schild/schild/gateway/internal/feature/bots/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots/impl/published_ranges"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// A real search engine stays verified in a reload, by its name and by fetched
// ranges, before the new instance has started and when the old one is gone.
func TestReloadKeepsVerified(t *testing.T) {
	c := shipped(t)
	gen, _ := msg.ParseTime(c.GeneratedAt)
	now := func() time.Time { return gen.Add(40 * 24 * time.Hour) } // the ranges of the build are stale
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}`)
	}))
	defer srv.Close()
	cfg := bots_config.BotsConfig{Verify: bots_config.VerifyConfig{FCrDNS: boolp(true)}}
	learned := NewBotsState(now)
	first, err := newBotDetectorWithState(c, cfg, now, learned)
	if err != nil {
		t.Fatal(err)
	}
	byRange, byName := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7")
	id := first.ID("googlebot")
	if first.Verify(id, byRange) == VerificationVerified || first.Verify(id, byName) == VerificationVerified {
		t.Fatal("verified before anything is learned")
	}
	first.rangesClient = srv.Client()
	first.rangeSources = []published_ranges.Source{{ID: "googlebot", Format: published_ranges.FormatJSON, URLs: []string{srv.URL}}}
	if err := first.fetchRanges(t.Context()); err != nil {
		t.Fatal(err)
	}
	first.reverseDNS.store(byName, confirmedNames{expiresAt: now().Add(time.Hour).Unix(), count: 1, names: [maxNamesKept]string{"crawl.googlebot.com"}})

	second, err := newBotDetectorWithState(c, cfg, now, learned)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	for _, a := range []netip.Addr{byRange, byName} {
		if v := second.Verify(id, a); v != VerificationVerified {
			t.Errorf("%s after the reload: %s", a, VerificationName(v))
		}
	}
	// With the names switched off the new instance does not look at them.
	third, err := newBotDetectorWithState(c, bots_config.BotsConfig{}, now, learned)
	if err != nil {
		t.Fatal(err)
	}
	if v := third.Verify(id, byName); v != VerificationMismatch {
		t.Errorf("a name counts with bots.verify.fcrdns off: %s", VerificationName(v))
	}
}

// A new instance has the robots.txt the one before has read. Only the monitoring
// in proxy mode needs them.
func TestReloadKeepsRobots(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "User-agent: GPTBot\nDisallow: /private\n")
	}))
	defer up.Close()
	reg := sites.NewRegistry(sites.NewView(websites.Input{Mode: websites.ModeProxy}))
	website := reg.View().Websites()[0].ID
	learned := NewBotsState(nil)
	learned.fetchRobots.next = time.Now()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := func(monitoringOn bool) *BotsService {
		t.Helper()
		cfg := &config.Site{Upstream: config.Upstream{URL: up.URL}}
		s, err := NewBotsService(bots_config.BotsConfig{RangesFetch: boolp(false)}, cfg, reg, nil, log, learned)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Connect(modules.Others{monitoringModule{on: monitoringOn}}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := service(true)
	first.Stop() // a config that is refused never starts
	first.Start()
	for deadline := time.Now().Add(5 * time.Second); !first.RobotsFetched(website) && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	second := service(true)
	first.Stop()
	id, _ := second.BotID("gptbot")
	if !second.RobotsFetched(website) || !second.RobotsDisallowed(website, id, "/private/x") || second.RobotsDisallowed(website, id, "/") || second.RobotsDisallowed(website, 0, "/private/x") {
		t.Error("the robots.txt is gone after the reload")
	}
	off := service(false)
	off.Start()
	defer off.Stop()
	if off.Robots() != nil || off.RobotsFetched(website) || off.RobotsDisallowed(website, id, "/private/x") {
		t.Error("robots.txt observed with the monitoring off")
	}
}

// monitoringModule is a monitoring of which only the settings are asked.
type monitoringModule struct {
	monitoring.Monitoring
	modules.SchildService
	on bool
}

func (m monitoringModule) Settings() monitoring.Settings { return monitoring.Settings{Enabled: m.on} }

// The service fetches the ranges between Start and Stop.
func TestServiceFetchesRanges(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}`)
	}))
	defer srv.Close()
	learned := NewBotsState(nil)
	learned.fetchRanges.next = time.Now()
	s, err := NewBotsService(bots_config.BotsConfig{}, new(config.Site), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), learned)
	if err != nil {
		t.Fatal(err)
	}
	s.rangesClient = srv.Client()
	s.rangeSources = []published_ranges.Source{{ID: "googlebot", Format: published_ranges.FormatJSON, URLs: []string{srv.URL}}}
	verify := func() uint8 { return s.Verify(s.ID("googlebot"), netip.MustParseAddr("192.0.2.10")) }
	time.Sleep(20 * time.Millisecond)
	if verify() == VerificationVerified {
		t.Fatal("fetched before Start")
	}
	s.Start()
	defer s.Stop()
	for deadline := time.Now().Add(5 * time.Second); verify() != VerificationVerified; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the ranges were not fetched")
		}
	}
}

// Two instances share a schedule: a job runs once when it is due, never twice at
// the same time, and a job cut off by a reload is done by the new instance.
func TestSchedule(t *testing.T) {
	var s sharedSchedule
	s.next = time.Now().Add(20 * time.Millisecond)
	var runs, now atomic.Int32
	job := func(context.Context) {
		if now.Add(1) > 1 {
			t.Error("the job runs twice at the same time")
		}
		time.Sleep(10 * time.Millisecond)
		now.Add(-1)
		runs.Add(1)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { s.run(ctx, time.Hour, job) })
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	wg.Wait()
	if n := runs.Load(); n != 1 {
		t.Errorf("the job ran %d times, want once", n)
	}

	s.next = time.Now()
	ctx, cancel = context.WithCancel(t.Context())
	s.run(ctx, time.Hour, func(context.Context) { cancel() })
	if s.next.After(time.Now()) {
		t.Error("a job that was cut off counts as done")
	}
}

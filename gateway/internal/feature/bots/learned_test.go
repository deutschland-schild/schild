package bots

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
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots/rangesrc"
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
	cfg := config.Bots{Verify: config.BotsVerify{FCrDNS: boolp(true)}}
	learned := NewBotsState(now)
	first, err := newEngine(c, cfg, now, learned)
	if err != nil {
		t.Fatal(err)
	}
	byRange, byName := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7")
	id := first.ID("googlebot")
	if first.Verify(id, byRange) == VerVerified || first.Verify(id, byName) == VerVerified {
		t.Fatal("verified before anything is learned")
	}
	first.client = srv.Client()
	first.sources = []rangesrc.Source{{ID: "googlebot", Format: rangesrc.FormatJSON, URLs: []string{srv.URL}}}
	if err := first.FetchRanges(t.Context()); err != nil {
		t.Fatal(err)
	}
	first.fc.store(byName, fcEntry{exp: now().Add(time.Hour).Unix(), n: 1, names: [fcKeepNames]string{"crawl.googlebot.com"}})

	second, err := newEngine(c, cfg, now, learned)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	for _, a := range []netip.Addr{byRange, byName} {
		if v := second.Verify(id, a); v != VerVerified {
			t.Errorf("%s after the reload: %s", a, VerificationName(v))
		}
	}
	// With the names switched off the new instance does not look at them.
	third, err := newEngine(c, config.Bots{}, now, learned)
	if err != nil {
		t.Fatal(err)
	}
	if v := third.Verify(id, byName); v != VerMismatch {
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
	service := func(change func(*config.Site)) *Service {
		t.Helper()
		cfg := &config.Site{Upstream: config.Upstream{URL: up.URL}, Bots: config.Bots{RangesFetch: boolp(false)}}
		change(cfg)
		s, err := NewService(cfg, reg, nil, log, learned)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	same := func(*config.Site) {}
	first := service(same)
	first.Stop() // a config that is refused never starts
	first.Start()
	for deadline := time.Now().Add(5 * time.Second); !first.RobotsFetched(website) && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	second := service(same)
	first.Stop()
	id, _ := second.BotID("gptbot")
	if !second.RobotsFetched(website) || !second.RobotsDisallowed(website, id, "/private/x") || second.RobotsDisallowed(website, id, "/") || second.RobotsDisallowed(website, 0, "/private/x") {
		t.Error("the robots.txt is gone after the reload")
	}
	off := service(func(c *config.Site) { c.Monitoring.Enabled = boolp(false) })
	off.Start()
	defer off.Stop()
	if off.robots != nil || off.RobotsFetched(website) || off.RobotsDisallowed(website, id, "/private/x") {
		t.Error("robots.txt observed with the monitoring off")
	}
}

// The service fetches the ranges between Start and Stop.
func TestServiceFetchesRanges(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}`)
	}))
	defer srv.Close()
	learned := NewBotsState(nil)
	learned.fetchRanges.next = time.Now()
	s, err := NewService(new(config.Site), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), learned)
	if err != nil {
		t.Fatal(err)
	}
	s.client = srv.Client()
	s.sources = []rangesrc.Source{{ID: "googlebot", Format: rangesrc.FormatJSON, URLs: []string{srv.URL}}}
	verify := func() uint8 { return s.Verify(s.ID("googlebot"), netip.MustParseAddr("192.0.2.10")) }
	time.Sleep(20 * time.Millisecond)
	if verify() == VerVerified {
		t.Fatal("fetched before Start")
	}
	s.Start()
	defer s.Stop()
	for deadline := time.Now().Add(5 * time.Second); verify() != VerVerified; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the ranges were not fetched")
		}
	}
}

// Two instances share a schedule: a job runs once when it is due, never twice at
// the same time, and a job cut off by a reload is done by the new instance.
func TestSchedule(t *testing.T) {
	var s schedule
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

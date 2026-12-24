//go:build !release

package caddymodule_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

const visitor = "203.0.113.77"

// TestCountingOutlivesAReload: a reload makes the module anew around the same
// numbers and the same files. A request of the config before counts, also when
// it ends after the reload, and each one counts once.
func TestCountingOutlivesAReload(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	gateway := h.Gateway.Identity
	reached, release := make(chan struct{}), make(chan struct{})
	h.Backend.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			reached <- struct{}{}
			<-release
		}
		_, _ = io.WriteString(w, "app ok")
	})
	visit := func(path string) {
		resp := h.Visit("GET", path, visitor, "", "")
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	module, loops := apptest.Module[*impl.MonitoringService](h), startedLoops(h)
	numbers, requests := module.Numbers(), module.Requests()
	aTick(t, numbers)
	if n := caddymodule.References(gateway); n != 1 {
		t.Fatalf("after the start: %d references", n)
	}
	want := 0
	for range 2 {
		visit("/before")
		done := make(chan struct{})
		go func() { defer close(done); visit("/slow") }()
		<-reached
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
		http.DefaultClient.CloseIdleConnections()
		visit("/after")
		release <- struct{}{}
		<-done
		want += 3

		now := apptest.Module[*impl.MonitoringService](h)
		if now == module {
			t.Fatal("the reload kept the module of the config before")
		}
		module = now
		if now.Numbers() != numbers || now.Requests() != requests {
			t.Error("the reload opened the files again")
		}
		if n, l := caddymodule.References(gateway), monitoringLoops(); n != 1 || !slices.Equal(l, loops) {
			t.Errorf("after the reload: %d references, loops %v, want %v", n, l, loops)
		}
		h.WaitFor("every request in the ring", func() bool { return inRing(t, requests) == want })
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if n, l := caddymodule.References(gateway), monitoringLoops(); n != 0 || len(l) != 0 {
		t.Errorf("after the stop: %d references, loops %v", n, l)
	}
	if got := counted(t, filepath.Join(h.Dir, "data")); got != int64(want) {
		t.Errorf("metrics.db counts %d requests, want %d", got, want)
	}
}

// TestWhatTheGatewayHandsOver: the numbers of the gate and of schild.db reach the
// samples, after a reload too, and /metrics has the counters once.
func TestWhatTheGatewayHandsOver(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	for _, when := range []string{"after the start", "after a reload"} {
		m := h.Gateway.Monitor.(*impl.Monitor)
		now := time.Now()
		m.Sample(now)
		s, limits, retention := m.Snapshot(now).Schild, apptest.GateOf(h.Gateway).EvalLimits(), h.Gateway.Config().Retention
		if s.EvalSlotsMax != int64(limits.MaxConcurrent) || s.EventQueueCapacity < 2 || s.StoreBytes == 0 || s.StoreMaxBytes != int64(retention.MaxSizeMB)<<20 {
			t.Errorf("%s: %+v", when, s)
		}
		resp, err := http.Get("http://" + h.MetricsAddr + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || strings.Count(string(body), "# TYPE schild_http_requests_total ") != 1 {
			t.Errorf("%s: %v, /metrics: %d %.200s", when, err, resp.StatusCode, body)
		}
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
		http.DefaultClient.CloseIdleConnections()
	}
}

// TestReloadWithOtherSettings: the files have their sizes from the settings, so a reload
// that changes one is refused with its key, and the counting goes on. A default written out
// is no change.
func TestReloadWithOtherSettings(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"monitoring": `{"keep": {"minute_hours": 24}}`}})
	numbers := apptest.Module[*impl.MonitoringService](h).Numbers()
	h.ModuleSettings["monitoring"] = `{"enabled": true, "keep": {"minute_hours": 24, "ten_minute_days": 14}}`
	if _, err := h.Reload(); err != nil {
		t.Fatalf("the same settings: %v", err)
	}
	for settings, key := range map[string]string{
		`{"keep": {"minute_hours": 12}}`:                                 "apps.schild.modules.monitoring.keep.minute_hours",
		`{"enabled": false, "keep": {"minute_hours": 24}}`:               "apps.schild.modules.monitoring.enabled",
		`{"keep": {"minute_hours": 24}, "websites": {"max_tracked": 9}}`: "apps.schild.modules.monitoring.websites.max_tracked",
	} {
		h.ModuleSettings["monitoring"] = settings
		if _, err := h.Reload(); err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "restart schild") {
			t.Errorf("%s: %v, want a refusal that names %s", settings, err, key)
		}
	}
	m := apptest.Module[*impl.MonitoringService](h)
	if m.Numbers() != numbers || m.Settings().Keep.MinuteHours != 24 {
		t.Errorf("a refused reload changed the monitoring: %+v", m.Settings())
	}
}

// TestFailedReloadLeavesTheCounting: a config that makes the module and then
// cannot start closes nothing of the one that runs.
func TestFailedReloadLeavesTheCounting(t *testing.T) {
	h := apptest.New(t, apptest.Options{Listeners: true})
	gateway := h.Gateway.Identity
	module, loops := apptest.Module[*impl.MonitoringService](h), startedLoops(h)
	aTick(t, module.Numbers())
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	path := filepath.Join(h.Dir, "schild.yaml")
	yaml, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(yaml), h.ProxyAddr, busy.Addr().String(), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Reload(); err == nil {
		t.Fatal("a reload with a busy listener succeeded")
	}
	http.DefaultClient.CloseIdleConnections()
	if n, l := caddymodule.References(gateway), monitoringLoops(); n != 1 || !slices.Equal(l, loops) {
		t.Errorf("after the failed reload: %d references, loops %v, want %v", n, l, loops)
	}
	_ = h.Visit("GET", "/", visitor, "", "").Body.Close()
	h.WaitFor("the request in the ring", func() bool { return inRing(t, module.Requests()) == 1 })
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if n, l := caddymodule.References(gateway), monitoringLoops(); n != 0 || len(l) != 0 {
		t.Errorf("after the stop: %d references, loops %v", n, l)
	}
	if got := counted(t, filepath.Join(h.Dir, "data")); got != 1 {
		t.Errorf("metrics.db counts %d requests, want 1", got)
	}
}

// TestRefusedConfigs: the files close with the last config that has them, also
// when none of them started.
func TestRefusedConfigs(t *testing.T) {
	c, _ := core(t)
	first, endFirst := test_config.New(t, c)
	second, endSecond := test_config.New(t, c)
	a, err := new(caddymodule.MonitoringServiceFactory).Build(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := new(caddymodule.MonitoringServiceFactory).Build(t.Context(), second)
	if err != nil {
		t.Fatal(err)
	}
	m := a.(monitoring.Monitoring).Numbers().(*impl.Monitor)
	read := func() error {
		_, err := m.Buckets("1m", time.Now().Add(-time.Hour), "", 1, time.Now())
		return err
	}
	if b.(monitoring.Monitoring).Numbers() != monitoring.Numbers(m) {
		t.Fatal("a second config opened the files again")
	}
	endSecond()
	if err := read(); err != nil {
		t.Errorf("a refused config closed metrics.db of the other: %v", err)
	}
	endFirst()
	if err := read(); err == nil {
		t.Error("metrics.db is open after the last config")
	}
	if n := caddymodule.References(c.Gateway); n != 0 {
		t.Errorf("%d references", n)
	}
}

// TestRetentionBoundsTheRequests: what people changed of the retention lies in schild.db, so
// it is known from Load on. Build deletes nothing that it still keeps.
func TestRetentionBoundsTheRequests(t *testing.T) {
	gateway, storage := core(t)
	gateway.Config = func() *config.Site { return &config.Site{Retention: config.Retention{RawIPDays: 1, EventsDays: 1}} }
	c, end := test_config.New(t, gateway)
	defer end()
	m := new(caddymodule.MonitoringServiceFactory)
	m.SetDefaults()
	service, err := m.Build(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	keep := func() int {
		return service.(monitoring.Monitoring).Requests().(*request_ring.RequestRing).Stats().KeepHours
	}
	if keep() != m.Requests.KeepHours || keep() <= 24 {
		t.Fatalf("%d hours after Build, want the %d of the settings", keep(), m.Requests.KeepHours)
	}
	if err := test_config.Load(t, service, storage); err != nil {
		t.Fatal(err)
	}
	if keep() != 24 {
		t.Errorf("%d hours after Load, want the one day of the retention", keep())
	}
}

// TestCleanupInAnyOrder: the state can be given back before the gateway stops, or
// after it as the core does. What the gateway takes until it stops is
// written, and nothing is taken later.
func TestCleanupInAnyOrder(t *testing.T) {
	for _, cleanupFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("cleanup first %v", cleanupFirst), func(t *testing.T) {
			gateway, storage := core(t)
			c, cleanup := test_config.New(t, gateway)
			running, err := new(caddymodule.MonitoringServiceFactory).Build(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			if err := test_config.Load(t, running, storage); err != nil {
				t.Fatal(err)
			}
			running.Start()
			m := running.(monitoring.Monitoring)
			ring := m.Requests()
			// A request of another gateway of the group. The cursor moves on when it is taken.
			take := func() int {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				return ring.AddForeignWait(ctx, []reqring.RequestEntry{{T: time.Now().UnixMilli(), Client: netip.MustParseAddr(visitor), Site: "default", Host: "shop.example", RawPath: "/", Template: "/", Status: 200}})
			}
			read := func() error {
				_, err := m.Numbers().Buckets("1m", time.Now().Add(-time.Hour), "", 1, time.Now())
				return err
			}
			if cleanupFirst {
				cleanup()
			}
			if err := read(); err != nil {
				t.Errorf("metrics.db is closed while the gateway runs: %v", err)
			}
			if take() != 1 {
				t.Error("the ring takes nothing while the gateway runs")
			}
			running.Stop()
			if !cleanupFirst {
				cleanup()
			}
			if read() == nil {
				t.Error("metrics.db is open after the last stop")
			}
			if take() != 0 {
				t.Error("the ring takes a request that nobody writes")
			}
			again, err := request_ring.NewRequestRing(request_ring.RequestRingConfig{StoragePath: c.DataDir})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = again.Close() }()
			if n := inRing(t, again); n != 1 {
				t.Errorf("%d requests on the disk, want the one that was taken", n)
			}
		})
	}
}

// core is what a gateway gives the module before anything runs, and its storage.
func core(t *testing.T) (modules.SchildCore, modules.SchildService) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg, log := &config.Site{}, slog.New(slog.DiscardHandler)
	return modules.SchildCore{Gateway: new(modules.GatewayIdentity), DataDir: dir, Config: func() *config.Site { return cfg }, Log: log,
		Events: eventlog.New(st, "test", nil, log), Started: time.Now(),
		ForMonitoring: modules.ForMonitoring{EvalSlots: func() (used, most int64) { return 0, 1 }}}, test_config.Storage(st)
}

// aTick waits for the first second of the counting: a monitor that ends before it
// writes nothing.
func aTick(t *testing.T, n monitoring.Numbers) {
	t.Helper()
	ticks, replay, cancel, ok := n.(*impl.Monitor).Subscribe(0)
	if !ok {
		t.Fatal("no live view")
	}
	defer cancel()
	if len(replay) > 0 {
		return
	}
	select {
	case <-ticks:
	case <-time.After(10 * time.Second):
		t.Fatal("the monitor does not tick")
	}
}

func inRing(t *testing.T, r monitoring.Requests) int {
	t.Helper()
	r.(*request_ring.RequestRing).Flush()
	got, err := r.ByIP(t.Context(), netip.MustParseAddr(visitor), 100, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return len(got)
}

// counted is the sum of the requests in metrics.db of a gateway that ended.
func counted(t *testing.T, dir string) (n int64) {
	t.Helper()
	now := time.Now()
	m, err := impl.NewMonitor(impl.MonitorConfig{StoragePath: dir, Log: slog.New(slog.DiscardHandler)}, now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	page, err := m.Buckets("1m", now.Add(-time.Hour), "", 100, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range page.Items {
		n += b.Traffic.Requests
	}
	return n
}

// startedLoops waits until all four loops run: a start does not wait for them.
func startedLoops(h *apptest.Harness) (ids []string) {
	h.T.Helper()
	h.WaitFor("the four loops", func() bool { ids = monitoringLoops(); return len(ids) == 4 })
	return ids
}

var goroutine = regexp.MustCompile(`^goroutine (\d+) `)

// monitoringLoops are the goroutines that write the two files and read the server.
func monitoringLoops() (ids []string) {
	buf := make([]byte, 16<<20)
	for g := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		for _, f := range []string{"impl.(*Monitor).writer(", "impl.(*Monitor).samplerLoop(", "impl.(*Monitor).tickLoop(", "request_ring.(*RequestRing).run("} {
			if m := goroutine.FindStringSubmatch(g); m != nil && strings.Contains(g, f) {
				ids = append(ids, m[1])
			}
		}
	}
	slices.Sort(ids)
	return ids
}

//go:build !release

package test

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
)

// logTarget is an OTLP target. got counts the records by their schild.id,
// requests by their path.
type logTarget struct {
	*httptest.Server
	mu  sync.Mutex
	got map[string]int
}

func newLogTarget(t *testing.T) *logTarget {
	l := &logTarget{got: map[string]int{}}
	l.Server = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var body struct {
			ResourceLogs []struct {
				ScopeLogs []struct {
					LogRecords []struct {
						Attributes []struct {
							Key   string
							Value struct{ StringValue string }
						}
					}
				}
			}
		}
		z, err := gzip.NewReader(r.Body)
		if err == nil {
			err = json.NewDecoder(z).Decode(&body)
		}
		if err != nil {
			t.Errorf("a target got no OTLP: %v", err)
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, rec := range body.ResourceLogs[0].ScopeLogs[0].LogRecords {
			attr := map[string]string{}
			for _, a := range rec.Attributes {
				attr[a.Key] = a.Value.StringValue
			}
			if attr["schild.stream"] == "request" {
				l.got[attr["url.path"]]++
			} else {
				l.got[attr["schild.id"]]++
			}
		}
	}))
	t.Cleanup(l.Close)
	return l
}

func (l *logTarget) count(id string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.got[id]
}

// waitFor waits until all ids have arrived, for 5 seconds at most: a target gets what is queued
// for it after the reload has returned.
func (l *logTarget) waitFor(ids ...string) {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if !slices.ContainsFunc(ids, func(id string) bool { return l.count(id) == 0 }) {
			return
		}
	}
}

func exportTo(l *logTarget) string {
	// The interval is longer than the test: a record arrives because the queue
	// is sent at the end of its instance.
	return fmt.Sprintf(`{"streams": {"requests": true}, "flush_interval_ms": 60000, "otlp": {"enabled": true, "endpoint": %q}}`, l.URL+"/v1/logs")
}

func emit(gw *core.Gateway) string {
	return apptest.EventLogOf(gw).Emit(events.AccessLogin, time.Now(), events.AccessLoginData{Website: "default", AddressPrefix: "198.51.100.0/24"}, event_log.Index{})
}

// TestReloadSwapsTheExport (RFC-0153): a reload sends events and requests to the
// new target. Each goes to one of the two, also those that are written while the
// ReloadCaddyfile runs, and the last ones arrive when the gateway ends.
func TestReloadSwapsTheExport(t *testing.T) {
	first, second := newLogTarget(t), newLogTarget(t)
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"export": exportTo(first)}})
	reload := func(settings string) {
		t.Helper()
		h.ModuleSettings["export"] = settings
		if _, err := h.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	visit := func(path string) {
		t.Helper()
		if resp := h.Visit("GET", path, "198.51.100.7", "", ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}

	before := emit(h.Gateway)
	apptest.EventsOf(h.Gateway).Flush(t.Context())
	visit("/before")

	// Events and requests all the time while the target changes.
	var during []string
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			p := fmt.Sprintf("/during/%d", i)
			during = append(during, emit(h.Gateway), p)
			apptest.EventsOf(h.Gateway).Flush(t.Context())
			h.Visit("GET", p, "198.51.100.7", "", "")
		}
	}()
	reload(exportTo(second))
	time.Sleep(50 * time.Millisecond)
	close(stop)
	<-done
	after := emit(h.Gateway)
	apptest.EventsOf(h.Gateway).Flush(t.Context())
	visit("/after")

	first.waitFor(before, "/before")
	for _, id := range []string{before, "/before"} {
		if first.count(id) != 1 {
			t.Errorf("%s did not reach the target of its time once: %d", id, first.count(id))
		}
	}
	// Off, and nothing goes out. The target before gets what it has queued.
	reload(`{"otlp": {"enabled": false}}`)
	second.waitFor(after, "/after")
	for _, id := range []string{after, "/after"} {
		if first.count(id) != 0 || second.count(id) != 1 {
			t.Errorf("%s after the reload: %d and %d times, want 0 and 1", id, first.count(id), second.count(id))
		}
	}
	t.Logf("%d records during the reload", len(during))
	for _, id := range during {
		if n := first.count(id) + second.count(id); n != 1 {
			t.Errorf("%s arrived %d times", id, n)
		}
	}
	off := emit(h.Gateway)
	apptest.EventsOf(h.Gateway).Flush(t.Context())
	reload(exportTo(second))
	// Written when the gateway already stops.
	last := emit(h.Gateway)
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if first.count(off)+second.count(off) != 0 || second.count(last) != 1 {
		t.Errorf("written while off: %d times, the last event: %d times, want 0 and 1", first.count(off)+second.count(off), second.count(last))
	}
}

// TestReloadRefusesABrokenExport: the target before stays when the new one
// cannot work.
func TestReloadRefusesABrokenExport(t *testing.T) {
	target := newLogTarget(t)
	h := apptest.New(t, apptest.Options{Listeners: true, ModuleSettings: map[string]string{"export": exportTo(target)}})
	h.ModuleSettings["export"] = strings.Replace(exportTo(target), `"enabled": true,`, `"enabled": true, "bearer_token_file": "/nowhere/token",`, 1)
	if _, err := h.Reload(); err == nil || !strings.Contains(err.Error(), "bearer_token_file") {
		t.Fatalf("reload: %v, want an error that names bearer_token_file", err)
	}
	id := emit(h.Gateway)
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if target.count(id) != 1 {
		t.Errorf("an event after the refused reload arrived %d times", target.count(id))
	}
}

// TestARouteKeepsTheExport: the gateway makes a config itself when a website is added
// over the integration API. The modules keep their settings in it.
func TestARouteKeepsTheExport(t *testing.T) {
	target := newLogTarget(t)
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	b.ModuleSettings = map[string]string{"export": exportTo(target)}
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second"} { // the second starts from a config of the gateway
		if err := apptest.DynamicRoutesOf(b.Gateway).Put(t.Context(), reload_bench.BenchRoute(b, id)); err != nil {
			t.Fatal(err)
		}
	}
	id := emit(b.Gateway)
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	if target.count(id) != 1 {
		t.Errorf("an event after a website was added arrived %d times, want 1", target.count(id))
	}
}

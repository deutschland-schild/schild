package request_path

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/request_counters"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// clock is a settable g.Now.
type clock struct{ ms atomic.Int64 }

func (c *clock) now() time.Time      { return time.UnixMilli(c.ms.Load()) }
func (c *clock) set(t time.Time)     { c.ms.Store(t.UnixMilli()) }
func (c *clock) add(d time.Duration) { c.ms.Add(d.Milliseconds()) }

// blockFrom sends a blocked request from ip and returns the incident
// number on its block page.
func (e *tenv) blockFrom(t *testing.T, ip, path string) string {
	t.Helper()
	if e.h != nil {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Host = "shop.example"
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
		req.Header.Set("Accept", "text/html")
		req.Header.Set("X-Forwarded-For", ip)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		inc := rec.Header().Get("X-Schild-Incident")
		if rec.Code != 403 || inc == "" || !strings.Contains(rec.Body.String(), inc) {
			t.Fatalf("%s %s: status %d, incident %q", ip, path, rec.Code, inc)
		}
		return inc
	}
	req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
	req.Host = "shop.example"
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	resp.Body.Close()
	inc := resp.Header.Get("X-Schild-Incident")
	if resp.StatusCode != 403 || inc == "" || !strings.Contains(b.String(), inc) {
		t.Fatalf("%s %s: status %d, incident %q", ip, path, resp.StatusCode, inc)
	}
	return inc
}

// waitCount waits until the incident row has count n (the hits are folded
// in every aggFlushInterval).
func (e *tenv) waitCount(t *testing.T, id string, n int64) *stored_events.Incident {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		in, err := stored_events.GetIncident(context.Background(), e.st, decisions.IncidentOfRecord(id))
		if err == nil && in.Count == n {
			return in
		}
		if time.Now().After(deadline) {
			t.Fatalf("incident %s: %+v %v, want count %d", id, in, err, n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

const xss = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

func TestIncidentAggregateFlood(t *testing.T) {
	runInProcess(t, decide.ModeAutoblock, func(t *testing.T, e *tenv) {
		var c clock
		t0 := time.Date(2026, 10, 29, 12, 0, 10, 0, time.UTC)
		c.set(t0)
		e.g.Now = c.now

		// A flood of one client and rule in one minute: one row, one number.
		const n = 40
		first := e.blockFrom(t, "203.0.113.9", sqli)
		for i := 1; i < n; i++ {
			c.add(time.Second)
			if got := e.blockFrom(t, "203.0.113.9", sqli); got != first {
				t.Fatalf("request %d: incident %s, want %s", i, got, first)
			}
		}
		in := e.waitCount(t, first, n)
		if !in.Time.Equal(t0) || !in.FirstSeen.Equal(t0) || !in.LastSeen.Equal(t0.Add((n-1)*time.Second)) {
			t.Fatalf("aggregate times: %+v", in)
		}
		rows, err := stored_events.IncidentsInRange(context.Background(), e.st, t0.Add(-time.Hour), t0.Add(time.Hour), stored_events.IncidentFilter{}, 0, decisions.Incident{}, 100)
		if err != nil || len(rows) != 1 || rows[0].Count != n {
			t.Fatalf("rows: %v %d", err, len(rows))
		}
		blocked := e.events(t, stored_events.EventFilter{Type: events.RequestBlocked})
		if len(blocked) != n {
			t.Fatalf("%d blocked events, want %d", len(blocked), n)
		}
		for _, b := range blocked {
			if b.Incident != decisions.IncidentOfRecord(first) {
				t.Fatalf("event carries %s, want %s", b.Incident, first)
			}
		}
		if got := e.g.Counters.Sum(request_counters.Incidents, time.Hour, c.now()); got != 1 {
			t.Fatalf("incident counter %d, want 1", got)
		}

		// Another client, and the same client with another rule key, get their
		// own incidents; both aggregate on their own.
		other := e.blockFrom(t, "203.0.113.10", sqli)
		rule := e.blockFrom(t, "203.0.113.9", xss)
		if other == first || rule == first || other == rule {
			t.Fatalf("not separated: %s %s %s", first, other, rule)
		}
		if e.blockFrom(t, "203.0.113.10", sqli) != other || e.blockFrom(t, "203.0.113.9", xss) != rule {
			t.Fatal("separate keys must aggregate on their own")
		}
		// IPv6: one /64 is one client.
		v6 := e.blockFrom(t, "2001:db8:1:2::1", sqli)
		if e.blockFrom(t, "2001:db8:1:2:ffff::9", sqli) != v6 || e.blockFrom(t, "2001:db8:1:3::1", sqli) == v6 {
			t.Fatal("IPv6 key must be the /64")
		}

		// The next minute closes every open aggregate.
		c.set(t0.Add(time.Minute))
		next := e.blockFrom(t, "203.0.113.9", sqli)
		if next == first {
			t.Fatal("a later minute must start a new incident")
		}
		if e.blockFrom(t, "203.0.113.9", sqli) != next {
			t.Fatal("the new minute must aggregate")
		}
		e.waitCount(t, next, 2)
		e.waitCount(t, other, 2)
		e.waitCount(t, rule, 2)
		if in := e.waitCount(t, first, n); in.Count != n {
			t.Fatal("closed incident changed")
		}
		// A request of the closed minute gets its own incident.
		c.set(t0.Add(30 * time.Second))
		late := e.blockFrom(t, "203.0.113.9", sqli)
		if late == first || late == next {
			t.Fatal("a request of a closed minute must get its own incident")
		}
		e.waitCount(t, late, 1)
	})
}

func TestIncidentAggregateOpenCap(t *testing.T) {
	runInProcess(t, decide.ModeAutoblock, func(t *testing.T, e *tenv) {
		var c clock
		c.set(time.Date(2026, 10, 29, 12, 0, 10, 0, time.UTC))
		e.g.Now = c.now
		e.ev.LimitOpenIncidents(1)
		a := e.blockFrom(t, "203.0.113.1", sqli)
		b1 := e.blockFrom(t, "203.0.113.2", sqli)
		b2 := e.blockFrom(t, "203.0.113.2", sqli)
		if b1 == b2 || b1 == a {
			t.Fatalf("with every slot taken each request gets its own incident: %s %s %s", a, b1, b2)
		}
		if e.blockFrom(t, "203.0.113.1", sqli) != a {
			t.Fatal("the open aggregate keeps aggregating")
		}
		e.waitCount(t, a, 2)
		e.waitCount(t, b1, 1)
		e.waitCount(t, b2, 1)
	})
}

// Concurrent requests of one key all show the one number (run with -race).
func TestIncidentAggregateConcurrent(t *testing.T) {
	runInProcess(t, decide.ModeAutoblock, func(t *testing.T, e *tenv) {
		e.patient()
		var c clock
		c.set(time.Date(2026, 10, 29, 12, 0, 10, 0, time.UTC))
		e.g.Now = c.now
		const workers, per = 8, 10
		var mu sync.Mutex
		seen := map[string]int{}
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < per; i++ {
					id := e.blockFrom(t, "198.51.100.7", sqli)
					mu.Lock()
					seen[id]++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if len(seen) != 1 {
			t.Fatalf("numbers %v, want one", seen)
		}
		for id := range seen {
			e.waitCount(t, id, workers*per)
		}
	})
}

// TestFlushIncidents: FlushIncidents stores the queued incident and folds
// the pending hits at once, without waiting for the 500 ms tick (flaky
// TestAPIContract, evening measurement 2026-10-29 6).
func TestFlushIncidents(t *testing.T) {
	e := newEnv(t, decide.ModeAutoblock)
	var c clock
	c.set(time.Date(2026, 10, 29, 12, 0, 10, 0, time.UTC))
	e.g.Now = c.now
	first := e.blockFrom(t, "203.0.113.19", sqli)
	c.add(time.Second)
	if got := e.blockFrom(t, "203.0.113.19", sqli); got != first {
		t.Fatalf("second block: %s, want %s", got, first)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.ev.FlushIncidents(ctx)
	in, err := stored_events.GetIncident(context.Background(), e.st, decisions.IncidentOfRecord(first))
	if err != nil || in.Count != 2 {
		t.Fatalf("after FlushIncidents: %+v %v, want count 2", in, err)
	}
}

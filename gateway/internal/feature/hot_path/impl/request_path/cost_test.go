package request_path

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/request_inspection"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// ADR-0014 re-measurement, findings 2-4, at small scale. Evaluations are held
// with hooks that block on channels; no assertion depends on machine speed.

// sendFrom is send with a visitor address (X-Forwarded-For from the trusted
// loopback proxy) and extra headers.
func (e *tenv) sendFrom(ip, method, path, ctype, body string, hdr map[string]string) int {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	if e.h != nil {
		req := httptest.NewRequest(method, path, rd)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Host = "shop.example"
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
		req.Header.Set("Accept", "text/html")
		req.Header.Set("X-Forwarded-For", ip)
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		for k, v := range hdr {
			if k == "Host" {
				req.Host = v
				continue
			}
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Code
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Host = "shop.example"
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Forwarded-For", ip)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// manyArgs is a GET query like the re-measurement's (n short arguments of
// harmless text).
func manyArgs(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("f%d=lorem+ipsum+%d", i, i)
	}
	return strings.Join(parts, "&")
}

func form(n int) string {
	return "message=" + strings.Repeat("Sehr+geehrte+Damen+und+Herren+", n/30+1)[:n]
}

// Hard request-shape limits before any rule, every mode, never passed.
func TestRequestShapeLimits(t *testing.T) {
	e := newEnv(t, decide.ModeObserve)
	// The ordinary request at the end is evaluated by every rule. Under the
	// race detector on a busy machine that takes longer than the second of
	// newEnv, and the gate answers 503 as it should. The budget is not what
	// this test is about; a request over a shape limit never gets that far.
	e.patient()
	var evaluated atomic.Int64
	wafOf(e.g).TestHook = func(p string) {
		if p == "headers" {
			evaluated.Add(1)
		}
	}
	many := map[string]string{}
	for i := range 101 {
		many[fmt.Sprintf("X-H%d", i)] = "1"
	}
	cookies := make([]string, 151)
	for i := range cookies {
		cookies[i] = fmt.Sprintf("c%d=1", i)
	}
	cases := []struct {
		name, path string
		hdr        map[string]string
		code       string
		status     int
	}{
		{"query over 32 KiB", "/s?q=" + strings.Repeat("a", 33<<10), nil, "query_too_long", 400},
		{"request target over 40 KiB", "/" + strings.Repeat("schuhe/", 6<<10) + "?q=1", nil, "uri_too_long", 414},
		{"more than 100 headers", "/", many, "too_many_headers", 400},
		{"headers over 64 KiB", "/", map[string]string{"X-Big": strings.Repeat("a", 65<<10)}, "headers_too_large", 400},
		{"Host and headers over 64 KiB", "/", map[string]string{"Host": strings.Repeat("a", 40<<10) + ".example", "X-Big": strings.Repeat("a", 30<<10)}, "headers_too_large", 400},
		{"more than 150 cookies", "/", map[string]string{"Cookie": strings.Join(cookies, "; ")}, "too_many_cookies", 400},
	}
	for _, tc := range cases {
		if c := e.sendFrom("203.0.113.9", "GET", tc.path, "", "", tc.hdr); c != tc.status {
			t.Errorf("%s: %d, want %d", tc.name, c, tc.status)
		}
	}
	if evaluated.Load() != 0 || e.hits.Load() != 0 {
		t.Fatalf("over-limit request evaluated (%d) or forwarded (%d)", evaluated.Load(), e.hits.Load())
	}
	rows := e.events(t, stored_events.EventFilter{})
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Summary] = true
	}
	for _, tc := range cases {
		if !seen["hard limit "+tc.code] {
			t.Errorf("no event with hard limit %s (%v)", tc.code, seen)
		}
	}
	// A browser-like request with a long but ordinary query, 30 headers and 40 cookies passes.
	hdr := map[string]string{"Cookie": strings.Join(cookies[:40], "; ")}
	for i := range 25 {
		hdr[fmt.Sprintf("X-H%d", i)] = "1"
	}
	if c := e.sendFrom("203.0.113.9", "GET", "/shop?"+manyArgs(60), "", "", hdr); c != 200 {
		t.Fatalf("ordinary request: %d", c)
	}
}

// The re-measurement's flood in small: many-argument GETs (cheap per byte,
// expensive per evaluation) from many clients plus ordinary GETs from others.
// The expensive ones share the heavy slots; ordinary GETs keep being answered.
func TestManyArgsFloodKeepsOrdinaryGETsAnswered(t *testing.T) {
	runInProcess(t, decide.ModeObserve, func(t *testing.T, e *tenv) {
		s := e.g.Settings()
		wafOf(e.g).SetTimeout(time.Minute)
		s.Limits.Args = 1000
		e.g.SetSettings(s)
		wafOf(e.g).SetEvalLimits(request_inspection.EvalLimits{MaxConcurrent: 4, MaxHeavy: 2, QueueWait: 20 * time.Millisecond})
		h := newHolder("body")
		var bodies atomic.Int64
		wafOf(e.g).TestHook = func(p string) {
			if p == "body" && bodies.Add(1) > 2 {
				p = "passthrough" // hold the two flood requests that got the heavy slots
			}
			h.hook(p)
		}
		const flood = 10
		var wg sync.WaitGroup
		var busy, passed atomic.Int64
		for i := range flood {
			wg.Add(1)
			go func() {
				defer wg.Done()
				switch e.sendFrom(fmt.Sprintf("198.51.100.%d", 10+i), "GET", "/search?"+manyArgs(300), "", "", nil) {
				case 503:
					busy.Add(1)
				case 200:
					passed.Add(1)
				}
			}()
		}
		<-h.entered
		<-h.entered
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		if busy.Load() != flood-2 {
			t.Fatalf("busy %d, want %d", busy.Load(), flood-2)
		}
		for i := range 6 {
			if c := e.sendFrom(fmt.Sprintf("203.0.113.%d", 20+i), "GET", "/page?id=7", "", "", nil); c != 200 {
				t.Fatalf("ordinary GET %d during the flood: %d", i, c)
			}
		}
		close(h.release)
		wg.Wait()
		if passed.Load() != 2 || e.hits.Load() != 2+6 {
			t.Fatalf("passed %d, backend hits %d", passed.Load(), e.hits.Load())
		}
		if st := wafOf(e.g).EvalStats(); st.InFlight != 0 || st.MemInUse != 0 {
			t.Fatalf("not released: %+v", st)
		}
	})
}

// Security audit 2026-11-05: a long path costs CRS time like a long query
// but counted as cheap, so one client held every slot, the reserved ones
// too, and other visitors got 503. A long request target is expensive now:
// the client gets its share and ordinary GETs keep being answered.
func TestLongPathFloodKeepsOrdinaryGETsAnswered(t *testing.T) {
	runInProcess(t, decide.ModeObserve, func(t *testing.T, e *tenv) {
		wafOf(e.g).SetTimeout(time.Minute)
		wafOf(e.g).SetEvalLimits(request_inspection.EvalLimits{MaxConcurrent: 4, MaxHeavy: 2, PerClient: 2, QueueWait: 20 * time.Millisecond})
		h := newHolder("headers")
		var headers atomic.Int64
		wafOf(e.g).TestHook = func(p string) {
			if p == "headers" && headers.Add(1) > 2 {
				p = "passthrough" // hold the two long paths that got a slot
			}
			h.hook(p)
		}
		path := "/kategorie/" + strings.Repeat("schuhe-herren/", 600) // 8 KiB, under the hard limit
		const flood = 6
		var wg sync.WaitGroup
		var busy atomic.Int64
		for range flood {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if e.sendFrom("198.51.100.7", "GET", path, "", "", nil) == 503 {
					busy.Add(1)
				}
			}()
		}
		<-h.entered
		<-h.entered
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		if busy.Load() != flood-2 {
			t.Fatalf("busy %d, want %d", busy.Load(), flood-2)
		}
		for i := range 6 {
			if c := e.sendFrom(fmt.Sprintf("203.0.113.%d", 20+i), "GET", "/page?id=7", "", "", nil); c != 200 {
				t.Fatalf("ordinary GET %d during the flood: %d", i, c)
			}
		}
		close(h.release)
		wg.Wait()
		if e.hits.Load() != 2+6 {
			t.Fatalf("backend hits %d", e.hits.Load())
		}
	})
}

// Memory under a many-argument flood at small scale: with a budget for two
// evaluations, a flood of 12 holds at most two transactions at their peak
// (all transformed values cached), and the live heap grows by about two
// evaluations, not twelve.
func TestManyArgsFloodMemoryBound(t *testing.T) {
	runInProcess(t, decide.ModeObserve, func(t *testing.T, e *tenv) {
		s := e.g.Settings()
		wafOf(e.g).SetTimeout(time.Minute)
		s.Limits.Args = 1000
		e.g.SetSettings(s)
		query := manyArgs(400)
		cost := wafOf(e.g).EvalLimits().Estimate(request_inspection.Shape{QueryArgs: hard_limits.QueryArgs(query), QueryBytes: len(query)})
		wafOf(e.g).SetEvalLimits(request_inspection.EvalLimits{MaxConcurrent: 16, MaxHeavy: 8, PerClient: 16, MemBudget: 2*cost.Mem + cost.Mem/2, QueueWait: 20 * time.Millisecond})
		// Hold after phase 2, when the transaction holds the most.
		h := newHolder("body-done")
		wafOf(e.g).TestHook = h.hook
		// One unheld evaluation first, so pools and caches exist before the baseline.
		go func() { <-h.entered; h.release <- struct{}{} }()
		if c := e.sendFrom("198.51.100.1", "GET", "/search?"+query, "", "", nil); c != 200 {
			t.Fatalf("warm-up: %d", c)
		}
		runtime.GC()
		var m0 runtime.MemStats
		runtime.ReadMemStats(&m0)

		const flood = 12
		var wg sync.WaitGroup
		var busy atomic.Int64
		for i := range flood {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if e.sendFrom(fmt.Sprintf("198.51.100.%d", 10+i), "GET", "/search?"+query, "", "", nil) == 503 {
					busy.Add(1)
				}
			}()
		}
		<-h.entered
		<-h.entered
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		if busy.Load() != flood-2 {
			t.Fatalf("busy %d, want %d", busy.Load(), flood-2)
		}
		st := wafOf(e.g).EvalStats()
		if st.HeavyInFlight != 2 || st.MemInUse > wafOf(e.g).EvalLimits().MemBudget {
			t.Fatalf("held %d, mem %d of %d", st.HeavyInFlight, st.MemInUse, wafOf(e.g).EvalLimits().MemBudget)
		}
		runtime.GC()
		var m1 runtime.MemStats
		runtime.ReadMemStats(&m1)
		grown := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
		if grown > 2*cost.Mem {
			t.Fatalf("live heap grew by %d MiB with 2 evaluations held, estimate %d MiB each", grown>>20, cost.Mem>>20)
		}
		t.Logf("live heap +%d MiB with 2 of %d held (estimate %d MiB each)", grown>>20, flood, cost.Mem>>20)
		close(h.release)
		wg.Wait()
		if st := wafOf(e.g).EvalStats(); st.InFlight != 0 || st.MemInUse != 0 {
			t.Fatalf("not released: %+v", st)
		}
	})
}

func TestLargeFormWithinBodyAllowance(t *testing.T) {
	runInProcess(t, decide.ModeObserve, func(t *testing.T, e *tenv) {
		wafOf(e.g).SetTimeout(20 * time.Millisecond)
		wafOf(e.g).SetEvalLimits(request_inspection.EvalLimits{MaxConcurrent: 2, BodyAllowance: time.Second, QueueWait: time.Second})
		h := newHolder("body")
		wafOf(e.g).TestHook = h.hook
		code := make(chan int, 1)
		go func() {
			code <- e.sendFrom("198.51.100.5", "POST", "/contact", "application/x-www-form-urlencoded", form(40<<10), nil)
		}()
		<-h.entered
		time.Sleep(100 * time.Millisecond) // well past eval_timeout, far below the allowance (40 s)
		close(h.release)
		if c := <-code; c != 200 {
			t.Fatalf("large form: %d, want 200", c)
		}
		if e.hits.Load() != 1 {
			t.Fatalf("backend hits %d", e.hits.Load())
		}
	})
}

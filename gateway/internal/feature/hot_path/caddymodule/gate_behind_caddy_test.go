package caddymodule

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
)

// TestSharedGateAcrossLoads: two config loads in one process keep one gate
// and its counters.
func TestSharedGateAcrossLoads(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer backend.Close()
	g := embedded_caddy.NewGate(t)
	embedded_caddy.Bind(t, g)
	dir := embedded_caddy.Dir(t)
	addr := testport.Free(t)
	p := embedded_caddy.Port(addr)
	conf := func(sites ...string) []byte {
		var b strings.Builder
		fmt.Fprintf(&b, "{\n\tauto_https off\n}\n")
		for _, s := range sites {
			fmt.Fprintf(&b, "http://%s:%s {\n\tschild\n\treverse_proxy %s\n}\n", s, p, strings.TrimPrefix(backend.URL, "http://"))
		}
		ing, err := caddy_config.PrepareIngress(caddy_config.IngressOptions{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile", b.String()), DefaultStorage: filepath.Join(dir, "caddy")})
		if err != nil {
			t.Fatal(err)
		}
		return ing.JSON
	}
	if err := embedded_caddy.Load(conf("a.example.test")); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()
	c := &http.Client{}
	if r := embedded_caddy.Fetch(t, c, "http://"+addr+"/x", "a.example.test:"+p, nil); r.Status != 200 || r.Body != "ok" {
		t.Fatalf("first load: %+v", r)
	}
	if err := embedded_caddy.Load(conf("a.example.test", "b.example.test")); err != nil {
		t.Fatal(err)
	}
	// Load returns when the old servers have begun to shut down, not when
	// they are gone: a connection the first request left open may still
	// reach the old config, which has no site b and answers an empty 200
	// past schild. So ask on a new connection until the new config answers;
	// what the old one answered never came to the gate and is not counted.
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.CloseIdleConnections()
		r := embedded_caddy.Fetch(t, c, "http://"+addr+"/x", "b.example.test:"+p, nil)
		if r.Status == 200 && r.Body == "ok" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("second load: %+v", r)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r := embedded_caddy.Fetch(t, c, "http://"+addr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a.example.test:"+p, nil); r.Status != 403 {
		t.Fatalf("second load blocks: %+v", r)
	}
	if n := embedded_caddy.RequestsSettled(t, g, 3); n != 3 {
		t.Fatalf("one gate across loads: requests %d, want 3", n)
	}
	if n := g.Counters.Rolling.Sum(stats.Blocked, time.Hour, time.Now()); n != 1 {
		t.Fatalf("blocked %d", n)
	}
}

// TestPanicRecovered: a panic in the schild handler answers that request
// with 503 and Retry-After; the server keeps serving.
func TestPanicRecovered(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer backend.Close()
	g := embedded_caddy.NewGate(t)
	embedded_caddy.Bind(t, g)
	var boom atomic.Bool
	g.Now = func() time.Time {
		if boom.Load() {
			panic("test panic in the gate")
		}
		return time.Now()
	}
	dir := embedded_caddy.Dir(t)
	addr := testport.Free(t)
	p := embedded_caddy.Port(addr)
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", fmt.Sprintf("{\n\tauto_https off\n}\nhttp://a.example.test:%s {\n\tschild\n\treverse_proxy %s\n}\n", p, strings.TrimPrefix(backend.URL, "http://")))
	ing, err := caddy_config.PrepareIngress(caddy_config.IngressOptions{Caddyfile: cf, DefaultStorage: filepath.Join(dir, "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	if err := embedded_caddy.Load(ing.JSON); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()
	c := &http.Client{}
	url, host := "http://"+addr+"/x", "a.example.test:"+p
	if r := embedded_caddy.Fetch(t, c, url, host, nil); r.Status != 200 {
		t.Fatalf("before: %+v", r)
	}
	boom.Store(true)
	for i := 0; i < 3; i++ {
		if r := embedded_caddy.Fetch(t, c, url, host, nil); r.Status != 503 || r.Header.Get("Retry-After") == "" {
			t.Fatalf("panic: %+v", r)
		}
	}
	// FEAT-03: the reason panic keeps the block page (vector 028), also for a
	// browser navigation that would get the waiting page under overload.
	nav := map[string]string{"Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
	if r := embedded_caddy.Fetch(t, c, url, host, nav); r.Status != 503 || r.Header.Get("Retry-After") != "5" || r.Header.Get("Content-Language") != "" ||
		!strings.Contains(r.Body, "Prüfung dauert gerade zu lange") {
		t.Fatalf("panic, browser navigation: %+v", r)
	}
	boom.Store(false)
	if r := embedded_caddy.Fetch(t, c, url, host, nil); r.Status != 200 {
		t.Fatalf("after: %+v", r)
	}
}

// TestIngressTimeoutFailClosed: a hanging WAF evaluation answers 503 with
// Retry-After and never reaches the backend.
func TestIngressTimeoutFailClosed(t *testing.T) {
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer backend.Close()
	g := embedded_caddy.NewGate(t)
	s := g.Settings()
	s.EvalTimeout = 50 * time.Millisecond
	g.SetSettings(s)
	g.TestHook = func(string) { time.Sleep(300 * time.Millisecond) }
	embedded_caddy.Bind(t, g)
	dir := embedded_caddy.Dir(t)
	addr := testport.Free(t)
	p := embedded_caddy.Port(addr)
	cf := embedded_caddy.WriteFile(t, dir, "Caddyfile", fmt.Sprintf("{\n\tauto_https off\n}\nhttp://a.example.test:%s {\n\timport %s\n\treverse_proxy %s\n}\n", p,
		embedded_caddy.WriteFile(t, dir, "schild.caddy", "schild\n"), strings.TrimPrefix(backend.URL, "http://")))
	ing, err := caddy_config.PrepareIngress(caddy_config.IngressOptions{Caddyfile: cf, DefaultStorage: filepath.Join(dir, "caddy")})
	if err != nil {
		t.Fatal(err)
	}
	if err := embedded_caddy.Load(ing.JSON); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()
	r := embedded_caddy.Fetch(t, &http.Client{Timeout: 5 * time.Second}, "http://"+addr+"/x", "a.example.test:"+p, nil)
	if r.Status != 503 || r.Header.Get("Retry-After") == "" || hits.Load() != 0 {
		t.Fatalf("timeout: %+v hits %d", r, hits.Load())
	}
}

package caddymodule

import (
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// TestRecheckCountsOnce (FEAT-11, FEAT-13 amendment 2026-10-29, contract
// monitoring.Recheck): a request schild evaluates more than once, in
// handle_errors after a handle_path strip (P08) or again after a rewrite
// that follows a schild (nested), counts once and is recorded once with
// the combined outcome; a request whose error goes to a handle_errors
// without schild is still recorded once, when Caddy is done with it.
func TestRecheckCountsOnce(t *testing.T) {
	backend := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "backend %s", r.URL.Path)
	})}
	baddr := testport.Free(t)
	ln, err := net.Listen("tcp", baddr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = backend.Serve(ln) }()
	defer backend.Close()

	g := embedded_caddy.NewGate(t)
	var mu sync.Mutex
	var outcomes []string
	asks := g.Modules()
	asks.Finished = append(asks.Finished, finishedStageFunc(func(request hot_path.FinishedRequest) {
		mu.Lock()
		outcomes = append(outcomes, request.Outcome)
		mu.Unlock()
	}))
	g.UseModules(asks)
	embedded_caddy.Bind(t, g)
	empty := t.TempDir()
	const attack = "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E&id=1%27%20OR%201%3D1--"

	cases := []struct {
		name, sites, path string
		status            int
		outcome           string
	}{
		{"P08 handle_path strip, re-checked in handle_errors", `
http://a.example.test:%[1]s {
	import schild
	handle_path /app/* {
		root * %[3]s
		file_server
	}
	handle_errors {
		import schild
		reverse_proxy %[2]s
	}
}`, "/app/missing?q=hello", 200, "passed"},
		{"nested: schild, rewrite, schild", `
http://a.example.test:%[1]s {
	route {
		import schild
		rewrite * /inner{path}
		schild
		reverse_proxy %[2]s
	}
}`, "/page?q=hello", 200, "passed"},
		{"nested: the second evaluation blocks", `
http://a.example.test:%[1]s {
	route {
		import schild
		rewrite * /inner?` + attack + `
		schild
		reverse_proxy %[2]s
	}
}`, "/page", 403, "blocked"},
		{"error to a handle_errors without schild", `
http://a.example.test:%[1]s {
	import schild
	error 500
	handle_errors {
		respond "sorry" 500
	}
}`, "/x?q=hello", 500, "passed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := embedded_caddy.Dir(t)
			addr := testport.Free(t)
			p := embedded_caddy.Port(addr)
			caddyfile := fmt.Sprintf("{\n\tauto_https off\n\thttp_port %[1]s\n}\n\n(schild) {\n\tschild\n}\n"+tc.sites+"\n", p, baddr, filepath.ToSlash(empty))
			ing, err := checkedCaddyfile(embedded_caddy.WriteFile(t, dir, "Caddyfile", caddyfile), dir)
			if ing == nil {
				t.Fatal(err)
			}
			if err := embedded_caddy.Load(ing.JSON); err != nil {
				t.Fatal(err)
			}
			defer embedded_caddy.Stop()
			c := &http.Client{}
			// Warm-up: the first request may be retried while Caddy starts.
			embedded_caddy.Fetch(t, c, "http://"+addr+"/warm", "a.example.test:"+p, nil)
			time.Sleep(50 * time.Millisecond)
			mu.Lock()
			outcomes = nil
			mu.Unlock()
			e0 := embedded_caddy.RequestsSettled(t, g, 0)
			r := embedded_caddy.Fetch(t, c, "http://"+addr+tc.path, "a.example.test:"+p, nil)
			if r.Status != tc.status {
				t.Fatalf("status %d, want %d (%q)", r.Status, tc.status, r.Body)
			}
			deadline := time.Now().Add(2 * time.Second)
			for {
				mu.Lock()
				n := len(outcomes)
				mu.Unlock()
				if n > 0 || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			if n := embedded_caddy.RequestsSettled(t, g, e0+1) - e0; n != 1 {
				t.Fatalf("requests counted %d, want 1", n)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(outcomes) != 1 || outcomes[0] != tc.outcome {
				t.Fatalf("records %v, want one %s", outcomes, tc.outcome)
			}
		})
	}
}

type finishedStageFunc func(request hot_path.FinishedRequest)

func (f finishedStageFunc) Finished(request hot_path.FinishedRequest) { f(request) }

package caddymodule

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/embedded_caddy"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

// TestReloadWaitsForSlowServerGoroutine: net/http drops a request it has
// read when its server stops before the goroutine of the connection looks
// (server.go, "if c.server.shuttingDown() { return }"). On a busy machine
// that goroutine can wait long between the two. The reload has to outlast
// such a pause: here every connection pauses there for 150 ms.
func TestReloadWaitsForSlowServerGoroutine(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the socket of an address is kept on Linux only (impl/reload_socket)")
	}
	afterActive = func() { time.Sleep(150 * time.Millisecond) }
	t.Cleanup(func() { afterActive = nil })
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("app ok")) }))
	defer backend.Close()
	embedded_caddy.Bind(t, embedded_caddy.NewGate(t))
	dir := embedded_caddy.Dir(t)
	addr := testport.Free(t)
	config := func(extra int) []byte {
		text := "{\n\tauto_https off\n}\n"
		for i := 0; i <= extra; i++ {
			text += fmt.Sprintf("http://site%d.example:%s {\n\tschild\n\treverse_proxy %s\n}\n", i, embedded_caddy.Port(addr), strings.TrimPrefix(backend.URL, "http://"))
		}
		ing, err := caddy_config.PrepareIngress(caddy_config.IngressOptions{Caddyfile: embedded_caddy.WriteFile(t, dir, "Caddyfile", text), DefaultStorage: filepath.Join(dir, "caddy-data")})
		if err != nil {
			t.Fatal(err)
		}
		return ing.JSON
	}
	if err := embedded_caddy.Load(config(0)); err != nil {
		t.Fatal(err)
	}
	defer embedded_caddy.Stop()
	var sent, failed atomic.Int64
	var first atomic.Value
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			// A new connection per request: the case a reload can lose.
			c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
			for {
				select {
				case <-stop:
					return
				default:
				}
				req, _ := http.NewRequest("GET", "http://"+addr+"/", nil)
				req.Host = "site0.example"
				resp, err := c.Do(req)
				sent.Add(1)
				if err == nil {
					if body := drain(resp.Body); resp.StatusCode == 200 && body == "app ok" {
						continue
					}
					err = fmt.Errorf("status %d", resp.StatusCode)
				}
				failed.Add(1)
				first.CompareAndSwap(nil, err.Error())
			}
		})
	}
	for i := 1; i <= 10; i++ {
		if err := embedded_caddy.Load(config(i)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	t.Logf("%d of %d requests failed over 10 reloads", failed.Load(), sent.Load())
	if failed.Load() > 0 {
		t.Fatalf("the first: %v", first.Load())
	}
}

func drain(r io.ReadCloser) string {
	b, _ := io.ReadAll(r)
	r.Close()
	return string(b)
}

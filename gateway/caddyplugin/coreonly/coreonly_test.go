// Package coreonly tests the plugin as a build without package standard has
// it: the core and no module. It is a package of its own because importing a
// module, as other tests do, registers it for the whole test binary.
package coreonly

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// TestCoreHasNoModules: the plugin without package standard registers no
// module, and protects a website.
func TestCoreHasNoModules(t *testing.T) {
	if n := len(caddyplugin.Modules()); n != 0 {
		t.Fatalf("%d modules in the core", n)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app ok") }))
	t.Cleanup(backend.Close)
	dir, err := os.MkdirTemp("", "sc") // short enough for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("SCHILD_DATA_DIR", dir)
	addr := testport.Free(t)
	site := fmt.Sprintf("config_version: 0\nnode_name: t\nagent_api: {listen: %q}\nlisten: {proxy: %q, dashboard: %q, metrics: %q}\nupstream: {url: %q}\n",
		testport.Free(t), addr, testport.Free(t), testport.Free(t), backend.URL)
	cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	for path, want := range map[string]int{"/hello": 200, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E": 403} {
		if got := status(t, "http://"+addr+path); got != want {
			t.Errorf("%s: %d, want %d", path, got, want)
		}
	}
}

func status(t *testing.T, url string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

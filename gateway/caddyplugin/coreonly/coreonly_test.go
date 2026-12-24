// Package coreonly tests the smallest build there is: the core, the hot path and the
// storage, which every build needs (package without_storage). It is a package of its own
// because importing a module, as other tests do, registers it for the whole test binary.
package coreonly

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/caddyplugin"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/storage/caddymodule"
)

// withModule puts another module next to the hot path and the storage.
func withModule(cfg []byte, module string) []byte {
	return bytes.Replace(cfg, []byte(`"modules":{"hot_path":{},"storage":{}}`), []byte(`"modules":{"hot_path":{},"storage":{},`+module+`}`), 1)
}

// TestCoreWithWhatItNeedsAlone: the plugin without package standard brings no module. With
// the hot path and the storage it serves the website, and nothing inspects the requests.
// Settings of a module that the build lacks are refused.
func TestCoreWithWhatItNeedsAlone(t *testing.T) {
	if ids := slices.Sorted(maps.Keys(caddyplugin.Modules())); !slices.Equal(ids, []string{"schild.hot_path", "schild.storage"}) {
		t.Fatalf("the build has %v, want the hot path and the storage alone", ids)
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
	load := func(site string) error {
		cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(site), map[string]any{"filename": filepath.Join(dir, "schild.yaml")})
		if err != nil {
			t.Fatal(err)
		}
		return caddy.Load(cfg, true)
	}
	site := fmt.Sprintf("config_version: 0\nnode_name: t\nlisten: {proxy: %q, metrics: %q}\nupstream: {url: %q}\n",
		addr, testport.Free(t), backend.URL)
	t.Cleanup(func() { _ = caddy.Stop() })
	// A gateway that belongs to a group never runs alone: settings of a module that the
	// build lacks are refused, by Caddy and by the adapter, which reads them first.
	group := fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q}`, testport.Free(t), filepath.Join(dir, "secret"))
	refusesGroup := func(yaml string) {
		t.Helper()
		adapter, file := caddyconfig.GetAdapter("schild"), map[string]any{"filename": filepath.Join(dir, "schild.yaml")}
		cfg, _, err := adapter.Adapt([]byte(yaml), file)
		if err != nil {
			t.Fatal(err)
		}
		inGroup := withModule(cfg, `"cluster":`+group)
		if err := caddy.Load(inGroup, true); err == nil || !strings.Contains(err.Error(), "schild.cluster") {
			t.Fatalf("%v, want an error that names the module", err)
		}
		if _, _, err := adapter.Adapt(inGroup, file); err == nil || !strings.Contains(err.Error(), "schild.cluster") {
			t.Fatalf("the adapter: %v, want an error that names the module", err)
		}
	}
	refusesGroup(site)
	// With a Caddyfile the storage of its certificates is of the module as well.
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("{\n\tauto_https off\n}\nhttp://a.example.test:8080 {\n\tschild\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refusesGroup(strings.NewReplacer("proxy: "+strconv.Quote(addr)+", ", "", "upstream: {url: "+strconv.Quote(backend.URL)+"}", "ingress: {caddyfile: "+caddyfile+"}").Replace(site))
	if err := load(site); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/hello": 200, "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E": 200} {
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

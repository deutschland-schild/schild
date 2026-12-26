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
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin"
	_ "github.com/deutschland-schild/schild/gateway/feature/hot_path/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/feature/storage/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// TestCoreWithWhatItNeedsAlone: the plugin without package standard brings no module. With
// the hot path and the storage it serves the website, and nothing inspects the requests.
// Settings of a module that the build lacks are refused.
func TestCoreWithWhatItNeedsAlone(t *testing.T) {
	if ids := slices.Sorted(maps.Keys(caddymodule.Modules())); !slices.Equal(ids, []string{"schild.hot_path", "schild.storage"}) {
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
	adapt := func(options string) ([]byte, error) {
		text := fmt.Sprintf("{\n\tauto_https off\n\tschild {\n%s\n\t}\n}\nhttp://%s {\n\tschild\n\treverse_proxy %s\n}\n", options, addr, backend.Listener.Addr())
		path := filepath.Join(dir, "Caddyfile")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := caddyconfig.GetAdapter("schild").Adapt([]byte(text), map[string]any{"filename": path})
		return cfg, err
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	// A gateway that belongs to a group never runs alone: settings of a module that the
	// build lacks are refused, by the adapter and by Caddy.
	if _, err := adapt("cluster {\nenabled on\n}"); err == nil || !strings.Contains(err.Error(), "cluster") {
		t.Fatalf("the adapter: %v, want an error that names the module", err)
	}
	cfg, err := adapt("")
	if err != nil {
		t.Fatal(err)
	}
	inGroup := bytes.Replace(cfg, []byte(`"modules":{`), []byte(`"modules":{"cluster":{"enabled":true},`), 1)
	if err := caddy.Load(inGroup, true); err == nil || !strings.Contains(err.Error(), "schild.cluster") {
		t.Fatalf("%v, want an error that names the module", err)
	}
	if err := caddy.Load(cfg, true); err != nil {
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

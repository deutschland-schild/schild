package waf_test

import (
	"fmt"
	"io"
	"maps"
	"net"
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

	"github.com/deutschland-schild/schild/contract/crowdsec"
	_ "github.com/deutschland-schild/schild/gateway/caddyplugin/waf"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
)

// TestMinimalWAFProfileAndStockPerSiteWAF verifies that:
//  1. caddyplugin/waf registers only limits, storage and waf (no dashboard/cluster/etc.),
//  2. Caddy's stock Caddyfile adapter (without --adapter schild) supports per-site
//     `schild { name ...; waf { crs ... } }` on named websites and `default`, and
//  3. live reload updates both per-site and global WAF modes without restarting the gateway.
func TestMinimalWAFProfileAndStockPerSiteWAF(t *testing.T) {
	t.Setenv(crowdsec.TestURLEnv, "http://127.0.0.1:9") // tests never reach the real hub
	wantMods := []string{"schild.limits", "schild.storage", "schild.waf"}
	if ids := slices.Sorted(maps.Keys(caddymodule.Modules())); !slices.Equal(ids, wantMods) {
		t.Fatalf("modules = %v, want %v", ids, wantMods)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "app ok")
	}))
	t.Cleanup(backend.Close)

	dir, err := os.MkdirTemp("", "sw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_DATA_HOME", dir)

	addr := testport.Free(t)
	_, port, _ := net.SplitHostPort(addr)
	render := func(globalCRS, shopCRS string) []byte {
		text := fmt.Sprintf(`{
	auto_https off
	admin off
	schild {
		data_dir %s
		waf {
			crs {
				mode %s
			}
		}
	}
}

http://shop.example.test:%s {
	schild {
		name shop
		waf {
			crs %s
		}
	}
	reverse_proxy %s
}

http://blog.example.test:%s {
	schild
	reverse_proxy %s
}
`, dir, globalCRS, port, shopCRS, backend.Listener.Addr().String(), port, backend.Listener.Addr().String())
		adapter := caddyconfig.GetAdapter("caddyfile")
		cfg, _, err := adapter.Adapt([]byte(text), map[string]any{"filename": filepath.Join(dir, "Caddyfile")})
		if err != nil {
			t.Fatalf("adapt: %v\n%s", err, text)
		}
		return cfg
	}

	if err := caddy.Load(render("block", "detect"), true); err != nil {
		t.Fatalf("initial caddy.Load: %v", err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	fetch := func(host, path string) int {
		t.Helper()
		var resp *http.Response
		var err error
		for range 50 {
			req, rerr := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
			if rerr != nil {
				t.Fatal(rerr)
			}
			req.Host = host + ":" + port
			if resp, err = client.Do(req); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%s%s: %v", host, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	const attack = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

	if got := fetch("shop.example.test", "/"); got != http.StatusOK {
		t.Fatalf("benign shop = %d, want 200", got)
	}
	if got := fetch("shop.example.test", attack); got != http.StatusOK {
		t.Fatalf("attack on shop (crs detect) = %d, want 200", got)
	}
	if got := fetch("blog.example.test", attack); got != http.StatusForbidden {
		t.Fatalf("attack on blog (global crs block) = %d, want 403", got)
	}

	// Live reload: flip global crs to detect and shop crs to block.
	if err := caddy.Load(render("detect", "block"), true); err != nil {
		t.Fatalf("live reload caddy.Load: %v", err)
	}
	if got := fetch("shop.example.test", attack); got != http.StatusForbidden {
		t.Fatalf("attack on shop after reload (crs block) = %d, want 403", got)
	}
	if got := fetch("blog.example.test", attack); got != http.StatusOK {
		t.Fatalf("attack on blog after reload (global crs detect) = %d, want 200", got)
	}

	// Crossing off on global crs is still refused on reload.
	if err := caddy.Load(render("off", "block"), true); err == nil || !strings.Contains(err.Error(), "waf.crs.mode") {
		t.Fatalf("reload crossing off = %v, want refusal naming waf.crs.mode", err)
	}
}

//go:build !release

package caddyplugin

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// TestNamedWebsitesOfOwnCaddyfile: in a Caddy with a Caddyfile of its own (an xcaddy build) a
// site block is the website it names, and those without a name are one website. The lock of
// one holds for this one only, and a reload brings other names.
func TestNamedWebsitesOfOwnCaddyfile(t *testing.T) {
	backend, _ := e2eBackend(t)
	site := writeSite(t)
	addr := testport.Free(t)
	_, port, _ := net.SplitHostPort(addr)
	config := func(names ...string) []byte {
		sites := ""
		for _, name := range names {
			sites += fmt.Sprintf("http://%[1]s.example.test:%[2]s {\n\tschild {\n\t\tname %[1]s\n\t}\n\treverse_proxy %[3]s\n}\n", name, port, backend.Listener.Addr())
		}
		return adaptedCaddyfile(t, caddyfileWithSchild(t, port, backend.URL, site.dir, site.dataDir())+sites)
	}
	if err := caddy.Load(config("shop", "intranet"), true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	gw := sessionOfPool(t, site.dataDir())
	runs := func(want ...string) {
		t.Helper()
		var ids []string
		for _, w := range gw.Websites().Websites {
			ids = append(ids, w.ID)
		}
		if !slices.Equal(ids, want) {
			t.Fatalf("the websites %v, want %v", ids, want)
		}
	}
	serves := func(host string, locked bool) {
		t.Helper()
		code, body := doHost(t, host, addr, "/", "")
		if locked && code != http.StatusServiceUnavailable || !locked && body != "app ok" {
			t.Errorf("%s answers %d %q, locked: %v", host, code, body, locked)
		}
	}
	runs("default", "intranet", "shop")
	serves("shop.example.test", false)

	lockWebsite(t, gw, "shop")
	serves("shop.example.test", true)
	serves("intranet.example.test", false)
	serves("a.example.test", false)
	if err := caddy.Load(config("intranet"), true); err == nil || !strings.Contains(err.Error(), "shop") {
		t.Fatalf("a reload without the locked website: %v", err)
	}
	runs("default", "intranet", "shop")
	serves("shop.example.test", true)

	if err := unlockWebsite(t.Context(), gw, "shop"); err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(config("intranet", "blog"), true); err != nil {
		t.Fatal(err)
	}
	runs("default", "blog", "intranet")
	serves("blog.example.test", false)

	lockWebsite(t, gw, "default")
	serves("a.example.test", true)
	serves("blog.example.test", false)
}

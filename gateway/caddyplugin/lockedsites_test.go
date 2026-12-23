//go:build !release

package caddyplugin

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// TestSitesFromElsewhereRefused: a gateway that started with a Caddyfile from
// schild takes no config without one. Its sites would go unchecked, a website
// with an access lock among them.
func TestSitesFromElsewhereRefused(t *testing.T) {
	s := startIngress(t, "a.example.test", "b.example.test")
	s.lock("b.example.test")
	plain := adaptedCaddyfile(t, caddyfileWithSchild(s.port, "http://"+s.backend, s.yaml)+
		fmt.Sprintf("http://b.example.test:%s {\n\treverse_proxy %s\n}\n", s.port, s.backend))
	if err := caddy.Load(plain, true); err == nil || !strings.Contains(err.Error(), "schild reload") {
		t.Fatalf("a config without the Caddyfile: %v", err)
	}
	if code, body := doHost(t, "b.example.test", s.addr, "/", ""); body == "app ok" {
		t.Fatalf("the locked website answers %d %q", code, body)
	}
	s.serves("a.example.test", "b.example.test")
}

// TestOwnCaddyfileAndAccessLock: a Caddy with a Caddyfile of its own (an
// xcaddy build) reloads as it likes, but not while an access lock is on, and
// none is set while it reloads.
func TestOwnCaddyfileAndAccessLock(t *testing.T) {
	backend, _ := e2eBackend(t)
	site := writeSite(t, "")
	addr := testport.Free(t)
	_, port, _ := net.SplitHostPort(addr)
	cfg := adaptedCaddyfile(t, caddyfileWithSchild(port, backend.URL, site.cfgPath))
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	gw := sessionOfPool(t, site.dataDir())
	website := gw.Sites.View().Websites()[0].ID

	set := make(chan struct{})
	early := false
	err := loadWith(t, cfg, func() {
		go func() { lockWebsite(t, gw, website); close(set) }()
		select {
		case <-set:
			early = true
		case <-time.After(300 * time.Millisecond):
		}
	})
	if err != nil {
		t.Fatalf("a reload without a lock: %v", err)
	}
	if early {
		t.Fatal("an access lock was set between the check of a reload and its end")
	}
	<-set
	if err := caddy.Load(cfg, true); err == nil || !strings.Contains(err.Error(), "access lock") || !strings.Contains(err.Error(), website) {
		t.Fatalf("a reload with the access lock on: %v", err)
	}
	if err := unlockWebsite(t.Context(), gw, website); err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatalf("a reload after the lock: %v", err)
	}
}

// TestProxyModeReloadsWithAccessLock: without a Caddyfile the adapter makes
// the one site itself, so an access lock stops no reload.
func TestProxyModeReloadsWithAccessLock(t *testing.T) {
	backend, _ := e2eBackend(t)
	dir, addr := socketDir(t), testport.Free(t)
	t.Setenv("SCHILD_DATA_DIR", dir)
	path := filepath.Join(dir, "schild.yaml")
	yaml := fmt.Sprintf("config_version: 0\nnode_name: t\nagent_api: {listen: %q}\nlisten: {proxy: %q, dashboard: %q, metrics: %q}\nupstream: {url: %q}\n",
		testport.Free(t), addr, testport.Free(t), testport.Free(t), backend.URL)
	load := func() error {
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := adaptSite(t, path, []byte(yaml))
		if err != nil {
			t.Fatal(err)
		}
		return caddy.Load(cfg, true)
	}
	if err := load(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = caddy.Stop() }()
	gw := sessionOfPool(t, dir)
	lockWebsite(t, gw, gw.Sites.View().Websites()[0].ID)
	yaml += "waiting_page: {enabled: false}\n"
	if err := load(); err != nil {
		t.Fatalf("a reload in proxy mode with an access lock: %v", err)
	}
	if gw.Config().WaitingPage.On() {
		t.Fatal("the reload did not take the change over")
	}
	waitTCP(t, addr, 10*time.Second)
	if _, body := do(t, addr, "/", ""); body == "app ok" {
		t.Fatal("the locked website is open")
	}
}

//go:build !release

package caddyplugin

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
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

// A request of a named route counts for the website of the site block that invokes the route:
// its lock holds, also when another website has the same host (FEAT-04).
func TestLockHoldsInANamedRoute(t *testing.T) {
	const app = "{\n\tauto_https off\n}\n&(app) {\n\troute {\n\t\tschild\n\t\treverse_proxy %s\n\t}\n}\n"
	_, other, _ := net.SplitHostPort(testport.Free(t))
	for _, tc := range []struct {
		name, sites string // the ports of the site and of another, the backend
		locked      string
		hosts       []string
	}{
		{"another website has the host", "http://a.example.test:%[2]s {\n\tschild {\n\t\tname status\n\t}\n\treverse_proxy %[3]s\n}\nhttp://a.example.test:%[1]s {\n\tinvoke app\n}\n",
			"a.example.test", []string{"a.example.test"}},
		{"a block with a name and without a host", "http://pub.example.test:%[2]s {\n\tschild\n\treverse_proxy %[3]s\n}\n:%[1]s {\n\thandle /x/* {\n\t\tschild {\n\t\t\tname intranet\n\t\t}\n\t\treverse_proxy %[3]s\n\t}\n\thandle {\n\t\tinvoke app\n\t}\n}\n",
			"intranet", []string{"pub.example.test", "other.example.test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := writeIngress(t)
			s.write(s.caddyfile, fmt.Sprintf(app, s.backend)+fmt.Sprintf(tc.sites, s.port, other, s.backend))
			s.start(s.dir)
			for _, host := range tc.hosts {
				if _, body := doHost(t, host, s.addr, "/", ""); body != "app ok" {
					t.Fatalf("%s before the lock: %q", host, body)
				}
			}
			s.lock(tc.locked)
			for _, host := range tc.hosts {
				if code, body := doHost(t, host, s.addr, "/", ""); code != http.StatusServiceUnavailable {
					t.Errorf("%s of the locked website answers %d %q", host, code, body)
				}
			}
		})
	}
}

// A schild.db that somebody moved away does not mean that nothing is locked: the running
// gateway has it open and holds its locks. A reload cannot read them and is refused.
func TestLockWithoutDatabaseFile(t *testing.T) {
	s := startIngress(t, "a.example.test", "b.example.test")
	s.lock("b.example.test")
	if err := os.Rename(filepath.Join(s.dir, "schild.db"), filepath.Join(s.dir, "schild.db.moved")); err != nil {
		t.Fatal(err)
	}
	text := s.text("a.example.test", "b.example.test")
	before, after, _ := strings.Cut(text, "http://b.example.test")
	s.write(s.caddyfile, before+"http://b.example.test"+strings.Replace(after, "\tschild\n", "\troute {\n\t\trespond /open open\n\t\tschild\n\t}\n", 1))
	if err := s.reload(); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("the reload: %v", err)
	}
	if code, body := doHost(t, "b.example.test", s.addr, "/open", ""); body == "open" {
		t.Errorf("the locked website answers %d %q", code, body)
	}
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
	website := gw.Websites().Websites[0].ID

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
	yaml := fmt.Sprintf("config_version: 0\nnode_name: t\nlisten: {proxy: %q, metrics: %q}\nupstream: {url: %q}\n",
		addr, testport.Free(t), backend.URL)
	dashboardAt(t, path, testport.Free(t))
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
	lockWebsite(t, gw, gw.Websites().Websites[0].ID)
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

// TestALockWaitsForTheReload (AC-13 of RFC-0174): a lock that is set after the check of a
// reload waits for its end, and the website answers as before until then. When the reload
// took the website away, nothing is locked. When Caddy refused the config after the check,
// the lock is in force.
func TestALockWaitsForTheReload(t *testing.T) {
	const website = "b.example.test"
	for name, refused := range map[string]bool{"loaded": false, "refused": true} {
		t.Run(name, func(t *testing.T) {
			s := startIngress(t, "a.example.test", website)
			s.write(s.caddyfile, s.text("a.example.test"))
			cfg, err := s.adapt()
			if err != nil {
				t.Fatal(err)
			}
			request := overOneConnection(t, s.addr)
			if code, body := request(website); body != "app ok" {
				t.Fatalf("a request before the reload: %d %q", code, body)
			}
			set := make(chan error, 1)
			during := func() {
				go func() {
					set <- lockCommand(t.Context(), s.app, host_commands.Request{Op: host_commands.OpAccessSet, Website: website,
						Access: &host_commands.AccessSet{Scope: access.ScopeSite, Password: "correct horse battery"}})
				}()
				select {
				case err := <-set:
					t.Errorf("the lock did not wait for the reload: %v", err)
					set <- err
				case <-time.After(300 * time.Millisecond):
				}
				if code, body := request(website); body != "app ok" {
					t.Errorf("a request during the reload: %d %q", code, body)
				}
			}
			if refused {
				refusedWith(t, cfg, during)
			} else if err := loadWith(t, cfg, during); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-set:
			case <-time.After(10 * time.Second):
				t.Fatal("the lock still waits after the reload")
			}
			if !refused {
				if err == nil || !strings.Contains(err.Error(), "unknown website") {
					t.Fatalf("a lock for the website that is gone: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if code, body := doHost(t, website, s.addr, "/", ""); code != http.StatusServiceUnavailable {
				t.Errorf("the locked website answers %d %q", code, body)
			}
		})
	}
}

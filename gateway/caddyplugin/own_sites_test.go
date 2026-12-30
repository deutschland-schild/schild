//go:build !release

package caddyplugin

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// ownSites is a Caddy with a Caddyfile of its own (an xcaddy build), whose sites a test writes.
type ownSites struct {
	t                    *testing.T
	site                 *testSite
	port, other, backend string // two ports for sites
}

func newOwnSites(t *testing.T) *ownSites {
	t.Helper()
	backend, _ := e2eBackend(t)
	_, port, _ := net.SplitHostPort(testport.Free(t))
	_, other, _ := net.SplitHostPort(testport.Free(t))
	return &ownSites{t: t, site: writeSite(t), port: port, other: other, backend: backend.Listener.Addr().String()}
}

// load runs sites, in which PORT, OTHER and APP stand for the ports and `reverse_proxy` to the
// backend.
func (s *ownSites) load(sites string) *core.Gateway {
	s.t.Helper()
	text := strings.NewReplacer("PORT", s.port, "OTHER", s.other, "APP", "reverse_proxy "+s.backend).Replace(sites)
	cfg := adaptedCaddyfile(s.t, withOptions(s.t, "{\n\tauto_https off\n\tadmin off\n}\n"+text, s.site.dir, s.site.dataDir()))
	if err := caddy.Load(cfg, true); err != nil {
		s.t.Fatalf("%v\n%s", err, text)
	}
	s.t.Cleanup(func() { _ = caddy.Stop() })
	return sessionOfPool(s.t, s.site.dataDir())
}

func (s *ownSites) get(host, path string) (int, string) {
	s.t.Helper()
	return doHost(s.t, host, "127.0.0.1:"+s.port, path, "")
}

// TestHostsOfNamedWebsites: a named website has the hosts of its site blocks, without those
// that a site of another website answers too.
func TestHostsOfNamedWebsites(t *testing.T) {
	s := newOwnSites(t)
	const shop = "{\n\tschild {\n\t\tname shop\n\t}\n\tAPP\n}\n"
	const plain = "{\n\tschild\n\tAPP\n}\n"
	for _, tc := range []struct{ name, sites, want string }{
		{"two blocks", "http://Shop.test:PORT, http://www.shop.test:PORT " + shop + "http://shop.test:OTHER, http://[::1]:OTHER " + shop + "http://blog.test:PORT " + plain, "shop.test www.shop.test ::1"},
		{"no host", "http://:PORT " + shop, ""},
		{"a host inside", "http://*.test:PORT {\n\t@shop host shop.test\n\thandle @shop {\n\t\tschild {\n\t\t\tname shop\n\t\t}\n\t\tAPP\n\t}\n\thandle {\n\t\tschild\n\t\tAPP\n\t}\n}\n", ""},
		{"a wildcard beside it", "http://shop.test:PORT " + shop + "http://*.test:PORT " + plain, "shop.test"},
		{"a wildcard on another port", "http://shop.test:PORT " + shop + "http://*.test:OTHER " + plain, ""},
		{"every host on this port", "http://shop.test:PORT " + shop + "http://:PORT " + plain, "shop.test"},
		{"every host on another port", "http://shop.test:PORT " + shop + "http://:OTHER " + plain, ""},
		{"one host of two on another port", "http://shop.test:PORT, http://www.shop.test:PORT " + shop + "http://shop.test:OTHER " + plain, "www.shop.test"},
		{"two websites by path", "http://shop.test:PORT {\n\thandle /a/* {\n\t\tschild {\n\t\t\tname shop\n\t\t}\n\t\tAPP\n\t}\n\thandle {\n\t\tschild\n\t\tAPP\n\t}\n}\n", ""},
		{"a named route beside it", "&(app) {\n\tschild\n\tAPP\n}\nhttp://shop.test:PORT {\n\thandle /a/* {\n\t\tschild {\n\t\t\tname shop\n\t\t}\n\t\tAPP\n\t}\n\thandle {\n\t\tinvoke app\n\t}\n}\n", ""},
	} {
		gw := s.load(tc.sites)
		w, ok := gw.Websites().Website("shop")
		if got := strings.Join(w.Hosts, " "); !ok || got != tc.want {
			t.Errorf("%s: the hosts %q, want %q", tc.name, got, tc.want)
		}
		if err := gw.Websites().Err; err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// TestErrorPageCountsForItsWebsite: `schild` in handle_errors needs no name. An error before
// the first `schild` of the site leads to it past the access lock, so it has to hold there.
func TestErrorPageCountsForItsWebsite(t *testing.T) {
	s := newOwnSites(t)
	gw := s.load(`http://shop.test:PORT {
	route {
		error /early 500
		schild {
			name shop
		}
		APP
	}
	handle_errors {
		schild
		APP
	}
}
http://blog.test:PORT {
	route {
		error /early 500
		schild
		APP
	}
	handle_errors {
		schild
		APP
	}
}
`)
	for _, host := range []string{"shop.test", "blog.test"} {
		if code, body := s.get(host, "/early"); body != "app ok" {
			t.Fatalf("%s before the lock: %d %q", host, code, body)
		}
	}
	lockWebsite(t, gw, "shop")
	if code, body := s.get("shop.test", "/early"); code != http.StatusServiceUnavailable || body == "app ok" {
		t.Errorf("the error page of the locked website answers %d %q", code, body)
	}
	if code, body := s.get("blog.test", "/early"); body != "app ok" {
		t.Errorf("the error page of the other website answers %d %q", code, body)
	}
	if err := gw.Websites().Err; err != nil {
		t.Error(err)
	}
}

// TestErrorPageOfSeveralWebsites: where the site block does not say the website of an error
// page, the operator hears of it, until the page has a name.
func TestErrorPageOfSeveralWebsites(t *testing.T) {
	s := newOwnSites(t)
	const site = "http://shop.test:PORT {\n\thandle /a/* {\n\t\tschild {\n\t\t\tname shop\n\t\t}\n\t\tAPP\n\t}\n\thandle {\n\t\t%s\n\t\tAPP\n\t}\n\thandle_errors {\n\t\t%s\n\t\tAPP\n\t}\n}\n"
	const named = "schild {\n\t\t\tname %s\n\t\t}"
	for _, tc := range []struct {
		name, sites string
		unclear     bool
	}{
		{"another one", fmt.Sprintf(site, fmt.Sprintf(named, "blog"), "schild"), true},
		{"one without a name", fmt.Sprintf(site, "schild", "schild"), true},
		{"a named route", "&(page) {\n\tschild\n\tAPP\n}\n" + fmt.Sprintf(site, fmt.Sprintf(named, "shop"), "invoke page"), true},
		{"the page has a name", fmt.Sprintf(site, "schild", fmt.Sprintf(named, "shop")), false},
	} {
		err := s.load(tc.sites).Websites().Err
		if (err != nil) != tc.unclear || err != nil && !strings.Contains(err.Error(), "shop.test") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// TestExceptionOfANamedWebsite: an exception from a rule holds for the named website alone.
func TestExceptionOfANamedWebsite(t *testing.T) {
	s := newOwnSites(t)
	gw := s.load("http://shop.test:PORT {\n\tschild {\n\t\tname shop\n\t}\n\tAPP\n}\nhttp://blog.test:PORT {\n\tschild\n\tAPP\n}\n")
	const attack = "/search?q=1%27+OR+%271%27%3D%271"
	for _, host := range []string{"shop.test", "blog.test"} {
		if code, _ := s.get(host, attack); code != http.StatusForbidden {
			t.Fatalf("%s before: %d", host, code)
		}
	}
	req := contractapi.ExceptionRequest{Website: "shop", Path: "/search", Target: "ARGS:q", Repository: "crs", Rules: []string{"942100"}, Reason: "SQL examples in the search"}
	exceptions, err := gw.RunningModules().FindOrAbsent(ruleset.NoRuleExceptions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exceptions.SetException(t.Context(), req, ruleset.Actor{Kind: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
	if code, body := s.get("shop.test", attack); body != "app ok" {
		t.Errorf("the website with the exception answers %d %q", code, body)
	}
	if code, _ := s.get("blog.test", attack); code != http.StatusForbidden {
		t.Errorf("the other website answers %d", code)
	}
	req.Website = "default"
	if _, err := exceptions.SetException(t.Context(), req, ruleset.Actor{Kind: author.Dashboard}); err == nil {
		t.Error("an exception for the website without hosts was accepted")
	}
}

// TestPerSiteWAFInOwnCaddyfile: per-site `schild { waf { ... } }` works in an operator's
// own Caddyfile for named websites and default, updates on reload, and refuses conflicting
// waf blocks on the same website.
func TestPerSiteWAFInOwnCaddyfile(t *testing.T) {
	s := newOwnSites(t)
	const attack = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
	siteText := func(shopMode, defaultMode string) string {
		return fmt.Sprintf(`http://shop.test:PORT {
	schild {
		name shop
		waf {
			crs %s
		}
	}
	APP
}
http://blog.test:PORT {
	schild {
		waf {
			crs %s
		}
	}
	APP
}
`, shopMode, defaultMode)
	}
	s.load(siteText("detect", "block"))
	if code, body := s.get("shop.test", attack); code != http.StatusOK || body != "app ok" {
		t.Fatalf("shop (detect) = %d %q, want 200 app ok", code, body)
	}
	if code, _ := s.get("blog.test", attack); code != http.StatusForbidden {
		t.Fatalf("blog (default block) = %d, want 403", code)
	}

	// Reload switches shop to block and unnamed default site to detect without restarting.
	s.load(siteText("block", "detect"))
	if code, _ := s.get("shop.test", attack); code != http.StatusForbidden {
		t.Fatalf("shop after reload (block) = %d, want 403", code)
	}
	if code, body := s.get("blog.test", attack); code != http.StatusOK || body != "app ok" {
		t.Fatalf("blog after reload (default detect) = %d %q, want 200 app ok", code, body)
	}

	// Two conflicting `schild { waf ... }` blocks for the same website are refused.
	conflict := strings.NewReplacer("PORT", s.port, "OTHER", s.other, "APP", "reverse_proxy "+s.backend).Replace(`{
	auto_https off
	admin off
}
http://shop.test:PORT {
	schild {
		name shop
		waf {
			crs detect
		}
	}
	APP
}
http://www.shop.test:OTHER {
	schild {
		name shop
		waf {
			crs block
		}
	}
	APP
}
`)
	cfg := adaptedCaddyfile(t, withOptions(t, conflict, s.site.dir, s.site.dataDir()))
	if err := caddy.Load(cfg, true); err == nil || !strings.Contains(err.Error(), "two different") {
		t.Fatalf("conflicting waf blocks = %v, want refusal naming two different", err)
	}
}

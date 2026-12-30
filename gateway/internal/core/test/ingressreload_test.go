//go:build !release

package test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/caddy-dns/hetzner/v2"
	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/accesslocktest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
)

func newReloadBench(t *testing.T, sites string) *reload_bench.ReloadBench {
	t.Helper()
	return reload_bench.StartReloadBench(t, reload_bench.ReloadGlobal+sites)
}

// block is a site block that answers with the test backend.
func block(hosts ...string) string {
	for i, h := range hosts {
		hosts[i] = "http://" + h + ":{port}"
	}
	return strings.Join(hosts, ", ") + " {\n\tschild\n\treverse_proxy {backend}\n}\n"
}

func TestIngressReload(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	if _, s := b.Body("shop.example"); s != "app ok" {
		t.Fatalf("before: %q", s)
	}
	if _, s := b.Body("neu.example"); s == "app ok" {
		t.Fatal("a host without a site block reached the backend")
	}
	gateBefore := apptest.GateOf(b.Gateway)
	res, err := b.ReloadCaddyfile(block("shop.example") + block("neu.example"))
	if err != nil || res.Unchanged || res.Websites != 2 {
		t.Fatalf("reload: %+v %v", res, err)
	}
	for _, h := range []string{"shop.example", "neu.example"} {
		if _, s := b.Body(h); s != "app ok" {
			t.Fatalf("%s after the reload: %q", h, s)
		}
	}
	// The new website is checked by the same gate, as website of its own.
	if code, _ := apptest.GetHost(t, "http://"+b.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "neu.example"); code != 403 {
		t.Fatalf("xss on the new website: %d", code)
	}
	if apptest.GateOf(b.Gateway) != gateBefore {
		t.Fatal("another gate")
	}
	if id := b.Gateway.Websites().Resolve("neu.example"); id != "neu.example" {
		t.Fatalf("website of the new host: %q", id)
	}
	if res, err = b.ReloadFile(); err != nil || !res.Unchanged {
		t.Fatalf("the same file again: %+v %v", res, err)
	}
	if _, err = b.ReloadCaddyfile(block("neu.example")); err != nil {
		t.Fatal(err)
	}
	if _, s := b.Body("shop.example"); s == "app ok" {
		t.Fatal("a website that is gone still reaches the backend")
	}
}

// TestIngressReloadWarnsOfDNSToken: a DNS provider without a usable token is
// a warning of the reload, as it is an error in the log of a start (ADR-0014),
// and the websites of the new Caddyfile are served.
func TestIngressReloadWarnsOfDNSToken(t *testing.T) {
	t.Setenv("LIBDNS_HETZNER_TOKEN", "")
	b := newReloadBench(t, block("shop.example"))
	b.Write("{\n\tauto_https off\n\tacme_dns hetzner {file." + b.Dir + "/none}\n}\n" + block("shop.example") + block("neu.example"))
	res, err := b.ReloadFile()
	if err != nil || res.Unchanged {
		t.Fatalf("reload: %+v %v", res, err)
	}
	if got := strings.Join(res.Warnings, "; "); !strings.Contains(got, "dns hetzner: the API token") {
		t.Fatalf("warnings: %q", got)
	}
	if _, s := b.Body("neu.example"); s != "app ok" {
		t.Fatalf("the new website: %q", s)
	}
}

// TestIngressReloadRefused: whatever schild refuses leaves the running
// Caddyfile in place.
func TestIngressReloadRefused(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	busy, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	_, other, _ := net.SplitHostPort(apptest.FreeAddr(t))
	for name, c := range map[string]struct{ text, want string }{
		"syntax":            {reload_bench.ReloadGlobal + "http://shop.example:{port} {\n\tschild\n\treverse_prox {backend}\n}\n", "reverse_prox"},
		"unprotected":       {reload_bench.ReloadGlobal + block("shop.example") + "http://offen.example:{port} {\n\treverse_proxy {backend}\n}\n", "without schild"},
		"another port":      {reload_bench.ReloadGlobal + block("shop.example") + "http://neu.example:" + fmt.Sprint(busy.Addr().(*net.TCPAddr).Port) + " {\n\tschild\n\treverse_proxy {backend}\n}\n", "address already in use"},
		"no file":           {"", "Caddyfile"},
		"empty":             {" \n", ""},
		"not UTF-8":         {reload_bench.ReloadGlobal + "# \xfc\n" + block("shop.example") + block("neu.example"), "UTF-8"},
		"a module it lacks": {reload_bench.ReloadGlobal + block("shop.example") + "http://neu.example:{port} {\n\tschild\n\treverse_proxy {backend} {\n\t\ttransport nix\n\t}\n}\n", "nix"},
		"a host in two websites, a block that goes by the Host": {reload_bench.ReloadGlobal + block("shop.example") + "http://shop.example:" + other + " {\n\tschild {\n\t\tname laden\n\t}\n\treverse_proxy {backend}\n}\n" +
			"http://:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n", "shop.example is in the websites shop.example and laden"},
		"fails to provision": {reload_bench.ReloadGlobal + block("shop.example") + "http://neu.example:{port} {\n\tschild\n\t@x expression \"1 +\"\n\treverse_proxy @x {backend}\n}\n", "expression"},
	} {
		t.Run(name, func(t *testing.T) {
			if c.text == "" {
				_ = os.Remove(filepath.Join(b.Dir, "Caddyfile"))
			} else {
				b.Write(c.text)
			}
			_, err := b.ReloadFile()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
			if _, s := b.Body("shop.example"); s != "app ok" {
				t.Fatalf("the running Caddyfile does not answer any more: %q", s)
			}
			if _, s := b.Body("neu.example"); s == "app ok" {
				t.Fatal("a refused Caddyfile is in force")
			}
			if n := len(b.Gateway.Websites().Websites); n != 1 {
				t.Fatalf("%d websites", n)
			}
		})
	}
	// And a good one works after all of them.
	if _, err := b.ReloadCaddyfile(block("shop.example") + block("neu.example")); err != nil {
		t.Fatal(err)
	}
	if _, s := b.Body("neu.example"); s != "app ok" {
		t.Fatalf("after the refusals: %q", s)
	}
}

// TestIngressReloadFirstHTTPBlock: with HTTPS websites and Caddy's redirects,
// the HTTP port is open before a block names it, for TCP only. A reload that
// adds the first http:// block on it, or removes the last one, opens and
// closes no socket. Another port, and HTTP/3 turned on or off for the HTTPS
// port, are opened and closed by the reload, and the other sites stay.
func TestIngressReloadFirstHTTPBlock(t *testing.T) {
	const h12, h123 = "\tservers {\n\t\tprotocols h1 h2\n\t}\n", "\tservers {\n\t\tprotocols h1 h2 h3\n\t}\n"
	for name, c := range map[string]struct{ servers, otherHTTP3 string }{
		"protocols h1 h2":          {h12, h123},
		"default protocols":        {"", h12},
		"options of the HTTP port": {"\tservers :{http} {\n\t\tprotocols h1\n\t}\n", h12},
	} {
		t.Run(name, func(t *testing.T) { firstHTTPBlock(t, c.servers, c.otherHTTP3) })
	}
}

func firstHTTPBlock(t *testing.T, servers, otherHTTP3 string) {
	_, httpPort, _ := net.SplitHostPort(apptest.FreeAddr(t))
	_, otherPort, _ := net.SplitHostPort(apptest.FreeAddr(t))
	global := func(servers string) string {
		return "{\n\thttp_port " + httpPort + "\n\tskip_install_trust\n" + strings.ReplaceAll(servers, "{http}", httpPort) + "}\n"
	}
	site := func(host string) string {
		return "https://" + host + ":{port} {\n\ttls internal\n\tschild\n\treverse_proxy {backend}\n}\n"
	}
	plainOn := func(port string) string {
		return "http://plain.example:" + port + " {\n\trespond \"plain\"\n}\n"
	}
	sites := site("intern.example") + site("shop.example")
	b := reload_bench.StartReloadBench(t, global(servers)+sites)
	noRedirect := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// onHTTP is the answer of the HTTP port under host.
	onHTTP := func(host string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://127.0.0.1:"+httpPort+"/", nil)
		req.Host = host
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		s, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(s)
	}
	shop := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "shop.example"}}} //nolint:gosec // the test's own CA
	t.Cleanup(shop.CloseIdleConnections)
	onHTTPS := func() string {
		req, _ := http.NewRequest("GET", "https://"+b.IngressAddr+"/", nil)
		req.Host = "shop.example"
		resp, err := shop.Do(req)
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		s, _ := io.ReadAll(resp.Body)
		return string(s)
	}
	serves := func(when string, plain bool) {
		t.Helper()
		// The certificate of tls internal comes a moment after the start.
		b.WaitFor("shop.example answers over HTTPS "+when, func() bool { return onHTTPS() == "app ok" })
		if code, _ := onHTTP("shop.example"); code != http.StatusPermanentRedirect {
			t.Fatalf("%s: shop.example on the HTTP port: %d, want the redirect", when, code)
		}
		if _, s := onHTTP("plain.example"); (s == "plain") != plain {
			t.Fatalf("%s: plain.example on the HTTP port: %q", when, s)
		}
	}
	serves("before", false)

	res, err := b.ReloadText(global(servers) + sites + plainOn(httpPort))
	if err != nil || res.Unchanged {
		t.Fatalf("the first http:// block on the HTTP port: %+v %v", res, err)
	}
	serves("with the block", true)

	for name, text := range map[string]string{
		"another port": global(servers) + sites + plainOn(httpPort) + plainOn(otherPort),
		"HTTP/3":       global(otherHTTP3) + sites + plainOn(httpPort),
	} {
		if res, err := b.ReloadText(text); err != nil || res.Unchanged {
			t.Fatalf("%s: %+v %v", name, res, err)
		}
		serves("with "+name, true)
		if name == "another port" {
			if code, body := apptest.GetHost(t, "http://127.0.0.1:"+otherPort+"/", "plain.example"); code != 200 || body != "plain" {
				t.Fatalf("the new port answers %d %q", code, body)
			}
		}
	}

	if res, err = b.ReloadText(global(servers) + sites); err != nil || res.Unchanged {
		t.Fatalf("the last http:// block removed: %+v %v", res, err)
	}
	serves("without the block", false)
	for name, text := range map[string]string{
		"another port": global(servers) + sites + plainOn(otherPort),
		"HTTP/3":       global(otherHTTP3) + sites,
	} {
		if res, err := b.ReloadText(text); err != nil || res.Unchanged {
			t.Fatalf("%s without the block: %+v %v", name, res, err)
		}
	}
	serves("at the end", false)
}

// TestIngressReloadKeepsAccessLock: no reload opens what an access lock or
// the maintenance mode closes.
func TestIngressReloadKeepsAccessLock(t *testing.T) {
	b := newReloadBench(t, block("intern.example", "www.intern.example")+block("shop.example"))
	pw := "korrekt-pferd-batterie"
	if _, err := apptest.AccessLockOf(t, b.Gateway).SetAccess(context.Background(), "intern.example", accesslocktest.AccessLockChange{
		Protection: access.Protection{Website: "intern.example", Scope: access.ScopeSite, Password: true}, Password: &pw, Actor: author.CLI}); err != nil {
		t.Fatal(err)
	}
	closed := func(when string) {
		t.Helper()
		for _, h := range []string{"intern.example", "www.intern.example"} {
			if code, _ := b.Body(h); code != http.StatusServiceUnavailable {
				t.Fatalf("%s: %s answers %d", when, h, code)
			}
		}
	}
	closed("before")
	for name, text := range map[string]string{
		"named by another host": block("www.intern.example", "intern.example") + block("shop.example"),
		"a host moves":          block("intern.example") + block("shop.example", "www.intern.example"),
		"gone":                  block("shop.example"),
	} {
		if _, err := b.ReloadCaddyfile(text); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatalf("%s: %v", name, err)
		}
		closed(name)
	}
	// It holds through a reload that keeps the block, wherever it stands.
	if _, err := b.ReloadCaddyfile(block("neu.example") + block("shop.example") + block("intern.example", "www.intern.example")); err != nil {
		t.Fatal(err)
	}
	closed("after a reload")
	if ok, err := apptest.AccessLockOf(t, b.Gateway).RemoveAccess(context.Background(), "intern.example", author.CLI, ""); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := b.ReloadCaddyfile(block("shop.example")); err != nil {
		t.Fatalf("after the lock ended: %v", err)
	}
}

// plain is a site block that does not run schild and reaches no backend.
func plain(hosts ...string) string {
	for i, h := range hosts {
		hosts[i] = "http://" + h + ":{port}"
	}
	return strings.Join(hosts, ", ") + " {\n\trespond \"open\"\n}\n"
}

// TestIngressReloadKeepsLockOfWildcard: no name leaves a lock on a wildcard
// host or on the block without a host, and no host of a locked website
// moves to a block that does not run schild.
func TestIngressReloadKeepsLockOfWildcard(t *testing.T) {
	lock := func(b *reload_bench.ReloadBench, id string) {
		t.Helper()
		pw := "korrekt-pferd-batterie"
		if _, err := apptest.AccessLockOf(t, b.Gateway).SetAccess(context.Background(), id, accesslocktest.AccessLockChange{
			Protection: access.Protection{Website: id, Scope: access.ScopeSite, Password: true}, Password: &pw, Actor: author.CLI}); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(b *reload_bench.ReloadBench, name, text string, hosts ...string) {
		t.Helper()
		if _, err := b.ReloadCaddyfile(text); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatalf("%s: %v", name, err)
		}
		for _, h := range hosts {
			if code, _ := b.Body(h); code != http.StatusServiceUnavailable {
				t.Fatalf("%s: %s answers %d", name, h, code)
			}
		}
	}
	t.Run("wildcard", func(t *testing.T) {
		wild := block("*.intern.example")
		b := newReloadBench(t, wild+block("frei.intern.example")+block("shop.example"))
		lock(b, "_.intern.example")
		if code, _ := b.Body("frei.intern.example"); code != http.StatusOK {
			t.Fatalf("a website of its own under the wildcard answers %d", code)
		}
		keep := wild + block("frei.intern.example")
		refused(b, "a new website under the wildcard", keep+block("shop.example")+block("a.intern.example"), "a.intern.example")
		refused(b, "a new host of another website", keep+block("shop.example", "a.intern.example"), "a.intern.example")
		refused(b, "a new block without schild", keep+block("shop.example")+plain("a.intern.example"), "a.intern.example")
		refused(b, "a wildcard that matches the same names", keep+block("shop.example")+plain("*.*.example"), "a.intern.example")
		// What stood outside the lock before stays, and what the wildcard
		// does not match is free.
		if _, err := b.ReloadCaddyfile(block("neu.example", "a.b.intern.example") + keep + block("shop.example")); err != nil {
			t.Fatal(err)
		}
		if code, _ := b.Body("a.intern.example"); code != http.StatusServiceUnavailable {
			t.Fatalf("after a reload: %d", code)
		}
	})
	t.Run("no host", func(t *testing.T) {
		any := "http://:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
		b := newReloadBench(t, any+block("shop.example"))
		lock(b, "_any")
		refused(b, "a new website", any+block("shop.example")+block("a.example"), "a.example")
		refused(b, "a new block without schild", any+block("shop.example")+plain("a.example"), "a.example")
		refused(b, "a new host of another website", any+block("shop.example", "a.example"), "a.example")
		if _, err := b.ReloadCaddyfile(any + block("shop.example")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a host moves to a block without schild", func(t *testing.T) {
		b := newReloadBench(t, block("intern.example", "www.intern.example")+plain("alt.example"))
		lock(b, "intern.example")
		refused(b, "moved", block("intern.example")+plain("alt.example", "www.intern.example"), "www.intern.example")
		refused(b, "removed", block("intern.example")+plain("alt.example"), "www.intern.example")
		// A block without schild that stood there before is no change.
		if _, err := b.ReloadCaddyfile(block("intern.example", "www.intern.example") + plain("alt.example") + block("neu.example")); err != nil {
			t.Fatal(err)
		}
	})
	// schild is in the block and reaches the backend.
	guarded := func(addr string) string {
		return addr + " {\n\tschild\n\treverse_proxy {backend}\n}\n"
	}
	t.Run("an address narrowed to a path", func(t *testing.T) {
		for name, rest := range map[string]string{"a wildcard website": block("*.example"), "a wildcard block without schild": plain("*.example")} {
			b := newReloadBench(t, block("intern.example")+rest)
			lock(b, "intern.example")
			refused(b, name, guarded("http://intern.example:{port}/app/*")+rest, "intern.example")
			_ = b.Stop()
		}
	})
	t.Run("a host moves to another port", func(t *testing.T) {
		_, p2, _ := net.SplitHostPort(apptest.FreeAddr(t))
		other := guarded("http://other.example:" + p2)
		b := newReloadBench(t, block("intern.example")+block("*.example")+other)
		lock(b, "intern.example")
		refused(b, "moved", guarded("http://intern.example:"+p2)+block("*.example")+other, "intern.example")
	})
	t.Run("an address schild cannot read", func(t *testing.T) {
		wild := block("*.intern.example")
		b := newReloadBench(t, wild+block("shop.example"))
		lock(b, "_.intern.example")
		refused(b, "under a wildcard", wild+block("shop.example")+plain("a_b.intern.example"), "a_b.intern.example")
		_ = b.Stop()
		any := guarded("http://:{port}")
		b = newReloadBench(t, any+block("shop.example"))
		lock(b, "_any")
		refused(b, "next to the block without a host", any+block("shop.example")+plain("a_b.example"), "a_b.example")
	})
	t.Run("a block of the website changes", func(t *testing.T) {
		branch := "http://intern.example:{port} {\n\thandle /open/* {\n\t\trespond \"open\"\n\t}\n\thandle {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n}\n"
		b := newReloadBench(t, block("intern.example")+block("shop.example"))
		lock(b, "intern.example")
		refused(b, "a branch without schild", branch+block("shop.example"), "intern.example")
		if code, _ := apptest.GetHost(t, "http://"+b.IngressAddr+"/open/x", "intern.example"); code != http.StatusServiceUnavailable {
			t.Fatalf("/open/x answers %d", code)
		}
		refused(b, "a request that matches no branch", "http://intern.example:{port} {\n\thandle /a/* {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n}\n"+block("shop.example"), "intern.example")
		refused(b, "errors answered without schild", "http://intern.example:{port} {\n\tschild\n\treverse_proxy {backend}\n\thandle_errors {\n\t\trespond \"err open\" 200\n\t}\n}\n"+block("shop.example"), "intern.example")
		_ = b.Stop()
		// A branch that was open when the lock was set does not grow.
		health := "http://intern.example:{port} {\n\thandle /health {\n\t\trespond \"ok\"\n\t}\n\thandle {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n}\n"
		b = newReloadBench(t, health+block("shop.example"))
		lock(b, "intern.example")
		refused(b, "the open branch takes everything", "http://intern.example:{port} {\n\thandle /never {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n\thandle {\n\t\trespond \"open\"\n\t}\n}\n"+block("shop.example"), "intern.example")
		// Other blocks change and come, before and after it in the file:
		// the adapter numbers the route groups through the whole file.
		if _, err := b.ReloadCaddyfile(block("a.example") + health + block("shop.example", "www.shop.example") + block("z.example")); err != nil {
			t.Fatal(err)
		}
		if code, _ := b.Body("intern.example"); code != http.StatusServiceUnavailable {
			t.Fatalf("after a reload: %d", code)
		}
	})
	t.Run("the order Caddy gives the blocks", func(t *testing.T) {
		long := "a-very-long-name.other.example"
		// A block with a wildcard host is sorted by its longest host: it
		// can come before the block of an exact host.
		own := block("intern.example", "*.intern.example")
		b := newReloadBench(t, own+block("shop.example"))
		lock(b, "intern.example")
		refused(b, "a new block without schild", own+block("shop.example")+plain("*.example", long), "intern.example")
		refused(b, "a new website", own+block("shop.example")+block("*.example", long), "intern.example")
		_ = b.Stop()
		b = newReloadBench(t, block("*.intern.example")+plain("*.*.example"))
		lock(b, "_.intern.example")
		refused(b, "a block outside gains a host", block("*.intern.example")+plain("*.*.example", long), "a.intern.example")
		_ = b.Stop()
		b = newReloadBench(t, block("intern.example")+plain("*.example", long))
		lock(b, "intern.example")
		refused(b, "the website gains a wildcard host", block("intern.example", "*.zz.example")+plain("*.example", long), "intern.example")
	})
	t.Run("a schild without a website of its own", func(t *testing.T) {
		// The block without a host with a second address: the adapter
		// drops that host from the route, so only the websites change.
		_, p2, _ := net.SplitHostPort(apptest.FreeAddr(t))
		b := newReloadBench(t, block("a.example")+guarded("http://:"+p2+", http://a.example:"+p2))
		lock(b, "a.example")
		other := func(when string) {
			t.Helper()
			if code, _ := apptest.GetHost(t, "http://127.0.0.1:"+p2+"/", "foo.example"); code != http.StatusServiceUnavailable {
				t.Fatalf("%s: any name on the second port answers %d", when, code)
			}
		}
		other("before")
		if _, err := b.ReloadCaddyfile(block("a.example") + guarded("http://:"+p2+", http://c.example:"+p2)); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatal(err)
		}
		other("after")
		_ = b.Stop()
		// A named route: the Host is looked up in the websites, and two
		// wildcard hosts are told apart by the order of their blocks.
		// Caddy keeps the first directive of a named route only, so the
		// two stand in a route.
		named := "&(guard) {\n\troute {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n}\n"
		w1, w2 := "http://*.intern.example:{port} {\n\tinvoke guard\n}\n", "http://x.*.example:{port} {\n\tinvoke guard\n}\n"
		b = newReloadBench(t, named+w1+w2)
		lock(b, "_.intern.example")
		refused(b, "the blocks change places", named+w2+w1+block("neu.example"), "x.intern.example")
	})
	t.Run("the order of the websites", func(t *testing.T) {
		// A schild without a website of its own looks the Host up in the
		// websites. Two wildcard hosts that match a name equally well are
		// told apart by the order of the websites, and that is the order
		// of their first blocks: a first block that shares no name with
		// the locked website can move another website in front of it.
		named := "&(guard) {\n\troute {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n}\n"
		own := "http://x.*.example:{port} {\n\tinvoke guard\n}\n"
		two := "http://c.example:{port}/two/*, http://*.intern.example:{port} {\n\tinvoke guard\n}\n"
		one := "http://c.example:{port}/one/* {\n\tinvoke guard\n}\n"
		b := newReloadBench(t, named+own+two)
		lock(b, "x._.example")
		if code, _ := b.Body("x.intern.example"); code != http.StatusServiceUnavailable {
			t.Fatalf("before: %d", code)
		}
		refused(b, "a new first block of the other website", named+one+own+two, "x.intern.example")
		_ = b.Stop()
		// The same Caddyfile with a block moved gives the same routes, and
		// -force loads it.
		b = newReloadBench(t, named+own+one+two)
		lock(b, "x._.example")
		b.Write(reload_bench.ReloadGlobal + named + one + own + two)
		if _, err := b.ReloadFile(); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatal(err)
		}
		if code, _ := b.Body("x.intern.example"); code != http.StatusServiceUnavailable {
			t.Fatalf("after -force: %d", code)
		}
		_ = b.Stop()
		// The schild of a block without a host on a second port.
		_, p2, _ := net.SplitHostPort(apptest.FreeAddr(t))
		open := "http://:" + p2 + " {\n\tschild\n\treverse_proxy {backend}\n}\n"
		site := func(addr string) string { return addr + " {\n\tschild\n\treverse_proxy {backend}\n}\n" }
		own, two, one = site("http://x.*.example:{port}"), site("http://c.example:{port}/two/*, http://*.intern.example:{port}"), site("http://c.example:{port}/one/*")
		b = newReloadBench(t, open+own+two)
		lock(b, "x._.example")
		second := func(when string) {
			t.Helper()
			if code, _ := apptest.GetHost(t, "http://127.0.0.1:"+p2+"/", "x.intern.example"); code != http.StatusServiceUnavailable {
				t.Fatalf("%s: the name on the second port answers %d", when, code)
			}
		}
		second("before")
		refused(b, "a new first block, with a block without a host", open+one+own+two)
		second("after")
	})
	t.Run("a name with a dot at the end", func(t *testing.T) {
		// Caddy keeps the dot: "shop.example." has three labels for it,
		// the last one empty, and "shop.example.*" matches it.
		own := block("shop.example.*")
		b := newReloadBench(t, own+block("other.example"))
		lock(b, "shop.example._")
		if code, _ := b.Body("shop.example."); code != http.StatusServiceUnavailable {
			t.Fatalf("before: %d", code)
		}
		refused(b, "a block for the name with the dot", own+block("other.example")+plain("shop.example."), "shop.example.")
	})
	t.Run("a variable named group", func(t *testing.T) {
		site := func(g string) string {
			return "http://intern.example:{port} {\n\tvars group " + g + "\n\t@open vars {vars.group} open\n\thandle @open {\n\t\trespond \"open\"\n\t}\n\thandle {\n\t\tschild\n\t\treverse_proxy {backend}\n\t}\n}\n"
		}
		b := newReloadBench(t, site("closed")+block("shop.example"))
		lock(b, "intern.example")
		refused(b, "the variable opens a branch", site("open")+block("shop.example"), "intern.example")
	})
	t.Run("the address of the client", func(t *testing.T) {
		b := newReloadBench(t, block("intern.example")+block("shop.example"))
		lock(b, "intern.example")
		b.Write("{\n\tauto_https off\n\tservers {\n\t\ttrusted_proxies static 0.0.0.0/0\n\t}\n}\n" + block("intern.example") + block("shop.example"))
		if _, err := b.ReloadFile(); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatal(err)
		}
	})
	t.Run("a setting of the server the check does not know", func(t *testing.T) {
		b := newReloadBench(t, block("intern.example")+block("shop.example"))
		lock(b, "intern.example")
		b.Write("{\n\tauto_https off\n\tservers {\n\t\ttrusted_proxies_unix\n\t}\n}\n" + block("intern.example") + block("shop.example"))
		if _, err := b.ReloadFile(); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatal(err)
		}
	})
	t.Run("maintenance mode", func(t *testing.T) {
		b := newReloadBench(t, block("*.intern.example")+block("shop.example"))
		if _, err := apptest.AccessLockOf(t, b.Gateway).SetMaintenance(context.Background(), "_.intern.example", true, "", author.CLI, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := b.ReloadCaddyfile(block("*.intern.example") + block("shop.example") + block("a.intern.example")); err == nil || !strings.Contains(err.Error(), "maintenance mode") {
			t.Fatal(err)
		}
		if code, _ := b.Body("a.intern.example"); code != http.StatusServiceUnavailable {
			t.Fatalf("a.intern.example answers %d", code)
		}
	})
}

// TestIngressReloadUnderLoad: no request fails while the Caddyfile is loaded
// again and again, over HTTP/1.1 with kept and with new connections and over
// HTTP/2, and a request that runs ends with the Caddyfile it started with.
func TestIngressReloadUnderLoad(t *testing.T) {
	t.Run("http", func(t *testing.T) { reloadUnderLoad(t, "http") })
	t.Run("https", func(t *testing.T) { reloadUnderLoad(t, "https") })
}

func reloadUnderLoad(t *testing.T, scheme string) {
	release := make(chan struct{})
	end := sync.OnceFunc(func() { close(release) })
	defer end()
	arrived := make(chan struct{})
	arrive := sync.OnceFunc(func() { close(arrived) })
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrive()
		<-release
		_, _ = io.WriteString(w, "slow ok")
	}))
	t.Cleanup(slow.Close)
	global, tlsLine := reload_bench.ReloadGlobal, ""
	if scheme == "https" {
		global, tlsLine = "{\n\tauto_https disable_redirects\n\tskip_install_trust\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n", "\ttls internal\n"
	}
	site := func(host, backend string) string {
		return scheme + "://" + host + ":{port} {\n" + tlsLine + "\tschild\n\treverse_proxy " + backend + "\n}\n"
	}
	sites := site("shop.example", "{backend}") + site("slow.example", strings.TrimPrefix(slow.URL, "http://"))
	b := &reload_bench.ReloadBench{Harness: apptest.New(t, apptest.Options{Listeners: true, Caddyfile: global + sites}), T: t}
	// This test counts what a reload costs. On a busy machine (the race
	// detector in CI) a request may wait longer than the 100 ms of the queue
	// for the WAF and is answered 503: load, not a reload.
	lim := apptest.InspectorOf(b.Gateway).EvalLimits()
	lim.QueueWait = time.Minute
	apptest.InspectorOf(b.Gateway).SetEvalLimits(lim)
	client := func(host string, kept, h2 bool, timeout time.Duration) func() (string, error) {
		tr := &http.Transport{DisableKeepAlives: !kept, ForceAttemptHTTP2: h2,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host}} //nolint:gosec // the test's own CA
		c := &http.Client{Transport: tr, Timeout: timeout}
		return func() (string, error) {
			req, _ := http.NewRequest("GET", scheme+"://"+b.IngressAddr+"/", nil)
			req.Host = host
			resp, err := c.Do(req)
			if err != nil {
				return "", err
			}
			defer resp.Body.Close()
			s, err := io.ReadAll(resp.Body)
			if h2 && resp.ProtoMajor != 2 {
				return "", fmt.Errorf("%s, want HTTP/2", resp.Proto)
			}
			return string(s), err
		}
	}
	// The certificate of tls internal comes a moment after the start.
	first := client("shop.example", false, false, 30*time.Second)
	for i := 0; ; i++ {
		s, err := first()
		if s == "app ok" {
			break
		}
		if i == 100 {
			t.Fatalf("before: %q %v", s, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	slowDone := make(chan string, 1)
	// Held open across all 20 reloads; under -race in CI those reloads can
	// take longer than 30 s, so the slow client must not time out first.
	get := client("slow.example", true, scheme == "https", 3*time.Minute)
	go func() {
		for i := 0; ; i++ {
			s, err := get()
			if err != nil {
				s = err.Error()
			}
			select {
			case <-arrived:
			default:
				// The certificate of slow.example may come after that of
				// shop.example.
				if i < 100 {
					time.Sleep(50 * time.Millisecond)
					continue
				}
			}
			slowDone <- s
			return
		}
	}()
	select {
	case <-arrived:
	case s := <-slowDone:
		t.Fatalf("the slow request did not arrive: %q", s)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var sent, failed atomic.Int64
	var firstErr atomic.Value
	var wg sync.WaitGroup
	for i := range 6 {
		h2 := scheme == "https" && i < 2
		get := client("shop.example", i%2 == 0, h2, 30*time.Second)
		wg.Go(func() {
			for ctx.Err() == nil {
				s, err := get()
				sent.Add(1)
				if err == nil && s == "app ok" {
					continue
				}
				failed.Add(1)
				firstErr.CompareAndSwap(nil, fmt.Sprintf("client %d: %q %v", i, s, err))
			}
		})
	}
	for i := range 20 {
		text := sites
		if i%2 == 0 {
			text += site(fmt.Sprintf("neu%d.example", i), "{backend}")
		}
		b.Write(global + text)
		if _, err := b.ReloadFile(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	t.Logf("%d of %d requests failed over 20 reloads", failed.Load(), sent.Load())
	if failed.Load() > 0 && runtime.GOOS == "linux" {
		// Elsewhere the socket of an address cannot be kept (hot_path/internal/reload_socket).
		t.Fatalf("the first: %v", firstErr.Load())
	}
	select {
	case s := <-slowDone:
		t.Fatalf("the running request ended early: %q", s)
	default:
	}
	end()
	if s := <-slowDone; s != "slow ok" {
		t.Fatalf("the running request: %q", s)
	}
}

// When the audit entry of a reload cannot be written, the Caddyfile is in
// force all the same (contracts/audit.md section 11).
func TestReloadThatIsNotAuditedRuns(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	b.Write(reload_bench.ReloadGlobal + block("shop.example") + block("neu.example"))
	if err := apptest.DatabaseOf(b.Gateway).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, s := b.Body("neu.example"); s != "app ok" {
		t.Fatalf("the new website: %q", s)
	}
}

// Without access to the data directory a command that only checks looks at the
// Caddyfile alone and says so, and so does the adapter.
func TestCheckWithoutAccessToTheDataDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everywhere")
	}
	b := newReloadBench(t, block("shop.example"))
	caddyfile, data := b.CaddyfilePath(), b.Data()
	locked := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	ing, note, err := caddy_config.CheckCaddyfileForCommand(caddyfile, locked, nil)
	if err != nil || ing == nil || !strings.Contains(note, "the routes cannot be read") {
		t.Fatalf("%v, note %q", err, note)
	}
	if _, note, err := caddy_config.CheckCaddyfileForCommand(caddyfile, data, nil); err != nil || note != "" {
		t.Fatalf("with access: %v, note %q", err, note)
	}
	// The gateway itself does not start on it.
	if err := caddy_config.DropSentCaddyfile(caddyfile, locked, slog.Default()); err == nil {
		t.Fatal("a start without access to the data directory goes on without a word")
	}
}

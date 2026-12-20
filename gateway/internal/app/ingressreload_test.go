//go:build !release

package app_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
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

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/control"

	// Register Hetzner DNS for ingress reload tests that adapt `acme_dns hetzner`;
	// the production binary registers it in cmd/schild so xcaddy builds stay free
	// of third-party DNS provider collisions.
	_ "github.com/caddy-dns/hetzner/v2"
)

// reloadBench is a gateway in ingress mode whose Caddyfile the test writes.
type reloadBench struct {
	*apptest.Harness
	t *testing.T
}

func newReloadBench(t *testing.T, sites string) *reloadBench {
	t.Helper()
	return startReloadBench(t, reloadGlobal+sites)
}

// startReloadBench is newReloadBench with a Caddyfile of the test's own,
// global options included.
func startReloadBench(t *testing.T, caddyfile string) *reloadBench {
	t.Helper()
	b := &reloadBench{Harness: apptest.New(t, apptest.Options{Listeners: true, Caddyfile: caddyfile}), t: t}
	// A reload is refused until the ingress of the start runs, which came a
	// moment after the harness returned on a busy machine. The same file
	// again changes nothing.
	b.WaitFor("the ingress of the start runs", func() bool {
		_, err := b.App.ReloadIngress(false)
		return err == nil
	})
	return b
}

const reloadGlobal = "{\n\tauto_https off\n}\n"

// block is a site block that answers with the test backend.
func block(hosts ...string) string {
	for i, h := range hosts {
		hosts[i] = "http://" + h + ":{port}"
	}
	return strings.Join(hosts, ", ") + " {\n\tschild\n\treverse_proxy {backend}\n}\n"
}

func (b *reloadBench) write(text string) {
	b.t.Helper()
	_, port, _ := net.SplitHostPort(b.IngressAddr)
	text = strings.NewReplacer("{backend}", strings.TrimPrefix(b.Backend.URL, "http://"), "{port}", port).Replace(text)
	if err := os.WriteFile(filepath.Join(b.Dir, "Caddyfile"), []byte(text), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

func (b *reloadBench) reload(text string) (app.IngressReload, error) {
	b.t.Helper()
	b.write(reloadGlobal + text)
	return b.App.ReloadIngress(false)
}

// reloadText is reload with a Caddyfile that has its own global options.
func (b *reloadBench) reloadText(text string) (app.IngressReload, error) {
	b.t.Helper()
	b.write(text)
	return b.App.ReloadIngress(false)
}

// status is the answer to GET / under host ("" for an answer without a
// site: Caddy writes an empty 200).
func (b *reloadBench) body(host string) (int, string) {
	b.t.Helper()
	return getHost(b.t, "http://"+b.IngressAddr+"/", host)
}

func TestIngressReload(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	if _, s := b.body("shop.example"); s != "app ok" {
		t.Fatalf("before: %q", s)
	}
	if _, s := b.body("neu.example"); s == "app ok" {
		t.Fatal("a host without a site block reached the backend")
	}
	gateBefore := b.App.Gate
	res, err := b.reload(block("shop.example") + block("neu.example"))
	if err != nil || res.Unchanged || res.Websites != 2 {
		t.Fatalf("reload: %+v %v", res, err)
	}
	for _, h := range []string{"shop.example", "neu.example"} {
		if _, s := b.body(h); s != "app ok" {
			t.Fatalf("%s after the reload: %q", h, s)
		}
	}
	// The new website is checked by the same gate, as website of its own.
	if code, _ := getHost(t, "http://"+b.IngressAddr+"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "neu.example"); code != 403 {
		t.Fatalf("xss on the new website: %d", code)
	}
	if b.App.Gate != gateBefore {
		t.Fatal("another gate")
	}
	if id := b.App.Sites.ID("neu.example"); id != "neu.example" {
		t.Fatalf("website of the new host: %q", id)
	}
	if res, err = b.App.ReloadIngress(false); err != nil || !res.Unchanged {
		t.Fatalf("the same file again: %+v %v", res, err)
	}
	if res, err = b.App.ReloadIngress(true); err != nil || res.Unchanged {
		t.Fatalf("forced: %+v %v", res, err)
	}
	if _, err = b.reload(block("neu.example")); err != nil {
		t.Fatal(err)
	}
	if _, s := b.body("shop.example"); s == "app ok" {
		t.Fatal("a website that is gone still reaches the backend")
	}
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.App.ReloadIngress(false); err == nil {
		t.Fatal("a stopped gateway reloaded")
	}
}

// TestIngressReloadWarnsOfDNSToken: a DNS provider without a usable token is
// a warning of the reload, as it is an error in the log of a start (ADR-0014),
// and the websites of the new Caddyfile are served.
func TestIngressReloadWarnsOfDNSToken(t *testing.T) {
	t.Setenv("LIBDNS_HETZNER_TOKEN", "")
	b := newReloadBench(t, block("shop.example"))
	b.write("{\n\tauto_https off\n\tacme_dns hetzner {file." + b.Dir + "/none}\n}\n" + block("shop.example") + block("neu.example"))
	res, err := b.App.ReloadIngress(false)
	if err != nil || res.Unchanged {
		t.Fatalf("reload: %+v %v", res, err)
	}
	if got := strings.Join(res.Warnings, "; "); !strings.Contains(got, "dns hetzner: the API token") {
		t.Fatalf("warnings: %q", got)
	}
	if _, s := b.body("neu.example"); s != "app ok" {
		t.Fatalf("the new website: %q", s)
	}
}

func (b *reloadBench) text(sites string) []byte {
	_, port, _ := net.SplitHostPort(b.IngressAddr)
	return []byte(strings.NewReplacer("{backend}", strings.TrimPrefix(b.Backend.URL, "http://"), "{port}", port).Replace(reloadGlobal + sites))
}

func (b *reloadBench) file() string {
	b.t.Helper()
	text, err := os.ReadFile(filepath.Join(b.Dir, "Caddyfile"))
	if err != nil {
		b.t.Fatal(err)
	}
	return string(text)
}

// sent is the Caddyfile the gateway keeps in its data directory, "" for none.
func (b *reloadBench) sent() string {
	b.t.Helper()
	text, err := os.ReadFile(app.SentCaddyfilePath(b.data()))
	if err != nil && !os.IsNotExist(err) {
		b.t.Fatal(err)
	}
	return string(text)
}

func (b *reloadBench) data() string { return filepath.Dir(b.App.Store.Path()) }

// TestIngressLoad: a sent Caddyfile is checked, loaded and kept in the data
// directory. The file of schild.yaml is never written, and the sent text is
// the one in force until a reload of the file.
func TestIngressLoad(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	before := b.file()
	two := b.text(block("shop.example") + block("neu.example"))
	res, err := b.App.LoadIngress(two, false)
	if err != nil || res.Unchanged || res.Websites != 2 {
		t.Fatalf("load: %+v %v", res, err)
	}
	if _, s := b.body("neu.example"); s != "app ok" {
		t.Fatalf("the new website: %q", s)
	}
	if b.sent() != string(two) {
		t.Fatal("the data directory does not hold the loaded text")
	}
	if id := b.App.Sites.ID("neu.example"); id != "neu.example" {
		t.Fatalf("website of the new host: %q", id)
	}
	// The same config with another text: nothing loaded, the text is kept.
	commented := append([]byte("# a comment\n"), two...)
	if res, err = b.App.LoadIngress(commented, false); err != nil || !res.Unchanged {
		t.Fatalf("the same config: %+v %v", res, err)
	}
	if b.sent() != string(commented) {
		t.Fatal("the data directory does not hold the new text")
	}
	if res, err = b.App.LoadIngress(commented, true); err != nil || res.Unchanged {
		t.Fatalf("forced: %+v %v", res, err)
	}
	for name, bad := range map[string][]byte{
		"empty":          []byte(" \n"),
		"no Caddyfile":   []byte("{\n"),
		"without schild": []byte(strings.ReplaceAll(string(two), "\tschild\n", "")),
		"other port":     []byte(string(two) + "http://other.example:1 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n"),
		"too large":      []byte(strings.Repeat("#", app.MaxCaddyfile+1)),
		"not UTF-8":      append([]byte("# \xfc\n"), two...),
	} {
		if _, err := b.App.LoadIngress(bad, false); err == nil {
			t.Fatalf("%s: loaded", name)
		}
		if b.sent() != string(commented) {
			t.Fatalf("%s: the kept text changed", name)
		}
		if _, s := b.body("neu.example"); s != "app ok" {
			t.Fatalf("%s: the running Caddyfile is gone: %q", name, s)
		}
	}
	if b.file() != before {
		t.Fatal("schild wrote the file of schild.yaml")
	}
	// A start reads the sent text, and so does a reload, which says so.
	if text, sent, err := app.CaddyfileInForce(b.App.Config(), b.data()); err != nil || !sent || string(text) != string(commented) {
		t.Fatalf("in force: %v %v", sent, err)
	}
	if n := app.WebsiteCount(b.App.Config(), b.data()); n != 2 {
		t.Fatalf("a start counts %d websites", n)
	}
	res, err = b.App.ReloadIngress(false)
	if err != nil || !res.Unchanged || !strings.Contains(strings.Join(res.Warnings, "\n"), "sent with schild ingress load is in force") {
		t.Fatalf("reload of the sent text: %+v %v", res, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(app.SentCaddyfilePath(b.data()))); len(entries) != 1 {
		t.Fatalf("files left next to the sent Caddyfile: %v", entries)
	}
	// Back to the file: the sent text is dropped.
	if res, err := b.App.CheckIngressReload(true); err != nil || !res.Checked || res.Websites != 1 || b.sent() == "" {
		t.Fatalf("check of the file: %+v %v", res, err)
	}
	if res, err = b.App.ReloadIngressFile(false); err != nil || res.Unchanged || res.Websites != 1 {
		t.Fatalf("reload of the file: %+v %v", res, err)
	}
	if _, s := b.body("neu.example"); s == "app ok" {
		t.Fatal("the sent Caddyfile still runs")
	}
	if b.sent() != "" {
		t.Fatal("the sent Caddyfile is still kept")
	}
	if res, err = b.App.ReloadIngress(false); err != nil || len(res.Warnings) != 0 {
		t.Fatalf("reload after: %+v %v", res, err)
	}
}

// TestIngressLoadKeepsAccessLock: a sent Caddyfile opens no locked website.
func TestIngressLoadKeepsAccessLock(t *testing.T) {
	b := newReloadBench(t, block("shop.example")+block("neu.example"))
	pw := "korrekt-pferd-batterie"
	if _, err := b.App.SetAccess(context.Background(), "shop.example", app.AccessChange{
		Protection: access.Protection{Website: "shop.example", Scope: access.ScopeSite, Password: true}, Password: &pw, Actor: "cli"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.App.LoadIngress(b.text(block("neu.example")), false); err == nil || !strings.Contains(err.Error(), "access lock") || app.IngressCode(err) != app.IngressLocked {
		t.Fatalf("a locked website left: %v", err)
	}
	if res, err := b.App.CheckIngress(b.text(block("neu.example"))); app.IngressCode(err) != app.IngressLocked || res.Checked {
		t.Fatalf("check of the same: %+v %v", res, err)
	}
	// A check of what the file holds changes nothing and says so.
	if res, err := b.App.CheckIngressReload(false); err != nil || !res.Checked || !res.Unchanged || res.Websites != 2 || len(res.SHA256) != 64 {
		t.Fatalf("check of the file: %+v %v", res, err)
	}
	if b.sent() != "" {
		t.Fatal("a refused Caddyfile is kept")
	}
}

// TestIngressLoadCaddyRefuses: a text that passes the checks of schild and
// that Caddy refuses leaves nothing behind.
func TestIngressLoadCaddyRefuses(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	first := b.text(block("shop.example") + block("alt.example"))
	if _, err := b.App.LoadIngress(first, false); err != nil {
		t.Fatal(err)
	}
	bad := b.text(block("shop.example") + "http://neu.example:{port} {\n\tschild\n\t@x expression \"1 +\"\n\treverse_proxy @x {backend}\n}\n")
	_, err := b.App.LoadIngress(bad, false)
	if app.IngressCode(err) != app.IngressCaddyRefused {
		t.Fatalf("got %v", err)
	}
	if b.sent() != string(first) {
		t.Fatal("the kept text is not the one that runs")
	}
	if entries, _ := os.ReadDir(filepath.Dir(app.SentCaddyfilePath(b.data()))); len(entries) != 1 {
		t.Fatalf("files left next to the sent Caddyfile: %v", entries)
	}
	if _, s := b.body("alt.example"); s != "app ok" {
		t.Fatalf("the running Caddyfile is gone: %q", s)
	}
	if n := len(b.App.Sites.View().Websites()); n != 2 {
		t.Fatalf("%d websites", n)
	}
}

// TestIngressLoadNotWritable: the text passes and cannot be kept, so nothing
// is loaded.
func TestIngressLoadNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes everywhere")
	}
	b := newReloadBench(t, block("shop.example"))
	dir := filepath.Dir(app.SentCaddyfilePath(b.data()))
	if err := os.MkdirAll(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err := b.App.LoadIngress(b.text(block("shop.example")+block("neu.example")), false)
	if err == nil || !strings.Contains(err.Error(), "Nothing was changed") || app.IngressCode(err) != app.IngressNotWritable {
		t.Fatalf("got %v", err)
	}
	if _, s := b.body("neu.example"); s == "app ok" {
		t.Fatal("a Caddyfile that a start would not read runs")
	}
}

// TestIngressLoadNotStored: the text runs and cannot take its place in the
// data directory. The answer says that it runs.
func TestIngressLoadNotStored(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	// A directory with a file in it: no rename replaces that.
	if err := os.MkdirAll(filepath.Join(app.SentCaddyfilePath(b.data()), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	two := b.text(block("shop.example") + block("neu.example"))
	res, err := b.App.LoadIngress(two, false)
	if app.IngressCode(err) != app.IngressNotStored || !strings.Contains(err.Error(), "the Caddyfile runs") {
		t.Fatalf("got %+v %v", res, err)
	}
	if _, s := b.body("neu.example"); s != "app ok" {
		t.Fatalf("the answer says it runs, and it does not: %q", s)
	}
	// What a start would read cannot be read: no start with another
	// Caddyfile, and a reload refuses.
	if _, err := app.IngressFor(b.App.Config(), b.data()); err == nil {
		t.Fatal("a start falls back to the file")
	}
	if _, err := b.App.ReloadIngress(false); err == nil {
		t.Fatal("a reload falls back to the file")
	}
}

// TestIngressReloadRefused: whatever schild refuses leaves the running
// Caddyfile in place.
func TestIngressReloadRefused(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	for name, c := range map[string]struct{ text, want string }{
		"syntax":             {reloadGlobal + "http://shop.example:{port} {\n\tschild\n\treverse_prox {backend}\n}\n", "reverse_prox"},
		"unprotected":        {reloadGlobal + block("shop.example") + "http://offen.example:{port} {\n\treverse_proxy {backend}\n}\n", "without schild"},
		"another port":       {reloadGlobal + block("shop.example") + "http://neu.example:" + fmt.Sprint(busy.Addr().(*net.TCPAddr).Port) + " {\n\tschild\n\treverse_proxy {backend}\n}\n", "needs a restart"},
		"no file":            {"", ""},
		"a module it lacks":  {reloadGlobal + block("shop.example") + "http://neu.example:{port} {\n\tschild\n\treverse_proxy {backend} {\n\t\ttransport nix\n\t}\n}\n", "nix"},
		"fails to provision": {reloadGlobal + block("shop.example") + "http://neu.example:{port} {\n\tschild\n\t@x expression \"1 +\"\n\treverse_proxy @x {backend}\n}\n", "load Caddyfile"},
	} {
		t.Run(name, func(t *testing.T) {
			if c.text == "" {
				_ = os.Remove(filepath.Join(b.Dir, "Caddyfile"))
			} else {
				b.write(c.text)
			}
			_, err := b.App.ReloadIngress(false)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
			if _, s := b.body("shop.example"); s != "app ok" {
				t.Fatalf("the running Caddyfile does not answer any more: %q", s)
			}
			if _, s := b.body("neu.example"); s == "app ok" {
				t.Fatal("a refused Caddyfile is in force")
			}
			if n := len(b.App.Sites.View().Websites()); n != 1 {
				t.Fatalf("%d websites", n)
			}
		})
	}
	// And a good one works after all of them.
	if _, err := b.reload(block("shop.example") + block("neu.example")); err != nil {
		t.Fatal(err)
	}
	if _, s := b.body("neu.example"); s != "app ok" {
		t.Fatalf("after the refusals: %q", s)
	}
}

// TestIngressReloadFirstHTTPBlock: with HTTPS websites and Caddy's redirects,
// the HTTP port is open before a block names it, for TCP only. A reload that
// adds the first http:// block on it, or removes the last one, opens and
// closes no socket and is not refused. Another port, and HTTP/3 turned on or
// off for the HTTPS port, still are.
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
	b := startReloadBench(t, global(servers)+sites)
	_, port, _ := net.SplitHostPort(b.IngressAddr)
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

	res, err := b.reloadText(global(servers) + sites + plainOn(httpPort))
	if err != nil || res.Unchanged {
		t.Fatalf("the first http:// block on the HTTP port: %+v %v", res, err)
	}
	serves("with the block", true)

	for name, c := range map[string]struct{ text, want string }{
		"another port": {global(servers) + sites + plainOn(httpPort) + plainOn(otherPort), ":" + otherPort},
		"HTTP/3":       {global(otherHTTP3) + sites + plainOn(httpPort), ":" + port + " (HTTP/3)"},
	} {
		_, err := b.reloadText(c.text)
		if err == nil || !strings.Contains(err.Error(), "needs a restart") || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want a refusal that names %q", name, err, c.want)
		}
		if strings.Contains(err.Error(), ":"+httpPort+" (HTTP/3)") {
			t.Fatalf("%s: HTTP/3 on the HTTP port, which speaks no TLS: %v", name, err)
		}
		serves("after the refusal of "+name, true)
	}

	if res, err = b.reloadText(global(servers) + sites); err != nil || res.Unchanged {
		t.Fatalf("the last http:// block removed: %+v %v", res, err)
	}
	serves("without the block", false)
	for name, text := range map[string]string{
		"another port": global(servers) + sites + plainOn(otherPort),
		"HTTP/3":       global(otherHTTP3) + sites,
	} {
		if _, err := b.reloadText(text); err == nil || !strings.Contains(err.Error(), "needs a restart") {
			t.Fatalf("%s without the block: %v", name, err)
		}
	}
	serves("at the end", false)
}

// TestIngressReloadKeepsAccessLock: no reload opens what an access lock or
// the maintenance mode closes.
func TestIngressReloadKeepsAccessLock(t *testing.T) {
	b := newReloadBench(t, block("intern.example", "www.intern.example")+block("shop.example"))
	pw := "korrekt-pferd-batterie"
	if _, err := b.App.SetAccess(context.Background(), "intern.example", app.AccessChange{
		Protection: access.Protection{Website: "intern.example", Scope: access.ScopeSite, Password: true}, Password: &pw, Actor: "cli"}); err != nil {
		t.Fatal(err)
	}
	closed := func(when string) {
		t.Helper()
		for _, h := range []string{"intern.example", "www.intern.example"} {
			if code, _ := b.body(h); code != http.StatusServiceUnavailable {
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
		if _, err := b.reload(text); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatalf("%s: %v", name, err)
		}
		closed(name)
	}
	// It holds through a reload that keeps the block, wherever it stands.
	if _, err := b.reload(block("neu.example") + block("shop.example") + block("intern.example", "www.intern.example")); err != nil {
		t.Fatal(err)
	}
	closed("after a reload")
	if ok, err := b.App.RemoveAccess(context.Background(), "intern.example", "cli", ""); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := b.reload(block("shop.example")); err != nil {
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
	lock := func(b *reloadBench, id string) {
		t.Helper()
		pw := "korrekt-pferd-batterie"
		if _, err := b.App.SetAccess(context.Background(), id, app.AccessChange{
			Protection: access.Protection{Website: id, Scope: access.ScopeSite, Password: true}, Password: &pw, Actor: "cli"}); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(b *reloadBench, name, text string, hosts ...string) {
		t.Helper()
		if _, err := b.reload(text); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatalf("%s: %v", name, err)
		}
		for _, h := range hosts {
			if code, _ := b.body(h); code != http.StatusServiceUnavailable {
				t.Fatalf("%s: %s answers %d", name, h, code)
			}
		}
	}
	t.Run("wildcard", func(t *testing.T) {
		wild := block("*.intern.example")
		b := newReloadBench(t, wild+block("frei.intern.example")+block("shop.example"))
		lock(b, "_.intern.example")
		if code, _ := b.body("frei.intern.example"); code != http.StatusOK {
			t.Fatalf("a website of its own under the wildcard answers %d", code)
		}
		keep := wild + block("frei.intern.example")
		refused(b, "a new website under the wildcard", keep+block("shop.example")+block("a.intern.example"), "a.intern.example")
		refused(b, "a new host of another website", keep+block("shop.example", "a.intern.example"), "a.intern.example")
		refused(b, "a new block without schild", keep+block("shop.example")+plain("a.intern.example"), "a.intern.example")
		refused(b, "a wildcard that matches the same names", keep+block("shop.example")+plain("*.*.example"), "a.intern.example")
		// What stood outside the lock before stays, and what the wildcard
		// does not match is free.
		if _, err := b.reload(block("neu.example", "a.b.intern.example") + keep + block("shop.example")); err != nil {
			t.Fatal(err)
		}
		if code, _ := b.body("a.intern.example"); code != http.StatusServiceUnavailable {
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
		if _, err := b.reload(any + block("shop.example")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a host moves to a block without schild", func(t *testing.T) {
		b := newReloadBench(t, block("intern.example", "www.intern.example")+plain("alt.example"))
		lock(b, "intern.example")
		refused(b, "moved", block("intern.example")+plain("alt.example", "www.intern.example"), "www.intern.example")
		refused(b, "removed", block("intern.example")+plain("alt.example"), "www.intern.example")
		// A block without schild that stood there before is no change.
		if _, err := b.reload(block("intern.example", "www.intern.example") + plain("alt.example") + block("neu.example")); err != nil {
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
		if code, _ := getHost(t, "http://"+b.IngressAddr+"/open/x", "intern.example"); code != http.StatusServiceUnavailable {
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
		if _, err := b.reload(block("a.example") + health + block("shop.example", "www.shop.example") + block("z.example")); err != nil {
			t.Fatal(err)
		}
		if code, _ := b.body("intern.example"); code != http.StatusServiceUnavailable {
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
			if code, _ := getHost(t, "http://127.0.0.1:"+p2+"/", "foo.example"); code != http.StatusServiceUnavailable {
				t.Fatalf("%s: any name on the second port answers %d", when, code)
			}
		}
		other("before")
		if _, err := b.reload(block("a.example") + guarded("http://:"+p2+", http://c.example:"+p2)); err == nil || !strings.Contains(err.Error(), "access lock") {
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
		if code, _ := b.body("x.intern.example"); code != http.StatusServiceUnavailable {
			t.Fatalf("before: %d", code)
		}
		refused(b, "a new first block of the other website", named+one+own+two, "x.intern.example")
		_ = b.Stop()
		// The same Caddyfile with a block moved gives the same routes, and
		// -force loads it.
		b = newReloadBench(t, named+own+one+two)
		lock(b, "x._.example")
		b.write(reloadGlobal + named + one + own + two)
		if _, err := b.App.ReloadIngress(true); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatal(err)
		}
		if code, _ := b.body("x.intern.example"); code != http.StatusServiceUnavailable {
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
			if code, _ := getHost(t, "http://127.0.0.1:"+p2+"/", "x.intern.example"); code != http.StatusServiceUnavailable {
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
		if code, _ := b.body("shop.example."); code != http.StatusServiceUnavailable {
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
		b.write("{\n\tauto_https off\n\tservers {\n\t\ttrusted_proxies static 0.0.0.0/0\n\t}\n}\n" + block("intern.example") + block("shop.example"))
		if _, err := b.App.ReloadIngress(false); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatal(err)
		}
	})
	t.Run("a setting of the server the check does not know", func(t *testing.T) {
		b := newReloadBench(t, block("intern.example")+block("shop.example"))
		lock(b, "intern.example")
		b.write("{\n\tauto_https off\n\tservers {\n\t\ttrusted_proxies_unix\n\t}\n}\n" + block("intern.example") + block("shop.example"))
		if _, err := b.App.ReloadIngress(false); err == nil || !strings.Contains(err.Error(), "access lock") {
			t.Fatal(err)
		}
	})
	t.Run("maintenance mode", func(t *testing.T) {
		b := newReloadBench(t, block("*.intern.example")+block("shop.example"))
		if _, err := b.App.SetMaintenance(context.Background(), "_.intern.example", true, "", "cli", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := b.reload(block("*.intern.example") + block("shop.example") + block("a.intern.example")); err == nil || !strings.Contains(err.Error(), "maintenance mode") {
			t.Fatal(err)
		}
		if code, _ := b.body("a.intern.example"); code != http.StatusServiceUnavailable {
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
	global, tlsLine := reloadGlobal, ""
	if scheme == "https" {
		global, tlsLine = "{\n\tauto_https disable_redirects\n\tskip_install_trust\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n", "\ttls internal\n"
	}
	site := func(host, backend string) string {
		return scheme + "://" + host + ":{port} {\n" + tlsLine + "\tschild\n\treverse_proxy " + backend + "\n}\n"
	}
	sites := site("shop.example", "{backend}") + site("slow.example", strings.TrimPrefix(slow.URL, "http://"))
	b := &reloadBench{Harness: apptest.New(t, apptest.Options{Listeners: true, Caddyfile: global + sites}), t: t}
	// This test counts what a reload costs. On a busy machine (the race
	// detector in CI) a request may wait longer than the 100 ms of the queue
	// for the WAF and is answered 503: load, not a reload.
	lim := b.App.Gate.EvalLimits()
	lim.QueueWait = time.Minute
	b.App.Gate.SetEvalLimits(lim)
	client := func(host string, kept, h2 bool) func() (string, error) {
		tr := &http.Transport{DisableKeepAlives: !kept, ForceAttemptHTTP2: h2,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host}} //nolint:gosec // the test's own CA
		c := &http.Client{Transport: tr, Timeout: 30 * time.Second}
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
	first := client("shop.example", false, false)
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
	get := client("slow.example", true, scheme == "https")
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
		get := client("shop.example", i%2 == 0, h2)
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
		b.write(global + text)
		if _, err := b.App.ReloadIngress(false); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	t.Logf("%d of %d requests failed over 20 reloads", failed.Load(), sent.Load())
	if failed.Load() > 0 && runtime.GOOS == "linux" {
		// Elsewhere the socket of an address cannot be kept (caddymod, socket.go).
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

// The audit entry of a reload has time of its own: a reload of many websites
// uses up the time of the request (FEAT-16, FEAT-01).
func TestIngressReloadAuditAfterTheDeadline(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	b.write(reloadGlobal + block("shop.example") + block("neu.example"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resp := b.App.Control(ctx, control.Request{Op: control.OpIngressReload, HostUser: "deploy"})
	if !resp.OK || resp.Stands || resp.Websites != 2 {
		t.Fatalf("%+v", resp)
	}
}

// When the audit entry cannot be written, the Caddyfile is in force all the
// same and the answer says so (contracts/audit.md section 4).
func TestIngressReloadNotAudited(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	b.write(reloadGlobal + block("shop.example") + block("neu.example"))
	if err := b.App.Store.Close(); err != nil {
		t.Fatal(err)
	}
	resp := b.App.Control(context.Background(), control.Request{Op: control.OpIngressReload, HostUser: "deploy"})
	if resp.OK || !resp.Stands || resp.Websites != 2 || !strings.Contains(resp.Error, "audit entry") {
		t.Fatalf("%+v", resp)
	}
	if _, s := b.body("neu.example"); s != "app ok" {
		t.Fatalf("the new website: %q", s)
	}
}

// A start reads the sent Caddyfile, not the file of schild.yaml, and removes
// what a load that did not end left behind (FEAT-01).
func TestIngressStartWithSentCaddyfile(t *testing.T) {
	sent := reloadGlobal + block("shop.example") + block("sent.example")
	h := apptest.New(t, apptest.Options{Listeners: true, Caddyfile: reloadGlobal + block("shop.example") + block("file.example"), SentCaddyfile: sent})
	b := &reloadBench{Harness: h, t: t}
	if _, s := b.body("sent.example"); s != "app ok" {
		t.Fatalf("the website of the sent Caddyfile: %q", s)
	}
	if id := b.App.Sites.ID("file.example"); id != "" {
		t.Fatalf("a website of the file is known: %q", id)
	}
	// The reload keeps the sent Caddyfile, reload -file goes back.
	res, err := b.App.ReloadIngress(false)
	if err != nil || !res.Unchanged || len(res.Warnings) == 0 {
		t.Fatalf("reload: %+v %v", res, err)
	}
	if _, err := b.App.ReloadIngressFile(false); err != nil {
		t.Fatal(err)
	}
	if _, s := b.body("file.example"); s != "app ok" {
		t.Fatalf("the website of the file after reload -file: %q", s)
	}
	if _, err := os.Stat(app.SentCaddyfilePath(b.data())); err == nil {
		t.Fatal("reload -file kept the sent Caddyfile")
	}
}

// A load whose audit entry cannot be written is in force and stored, and
// the answer has the code not_audited.
func TestIngressLoadNotAudited(t *testing.T) {
	b := newReloadBench(t, block("shop.example"))
	two := b.text(block("shop.example") + block("neu.example"))
	if err := b.App.Store.Close(); err != nil {
		t.Fatal(err)
	}
	resp := b.App.Control(context.Background(), control.Request{Op: control.OpIngressLoad, Caddyfile: string(two), HostUser: "deploy"})
	if resp.OK || !resp.Stands || resp.Code != app.IngressNotAudited || resp.Websites != 2 {
		t.Fatalf("%+v", resp)
	}
	if b.sent() != string(two) {
		t.Fatal("the data directory does not hold the loaded text")
	}
	if _, s := b.body("neu.example"); s != "app ok" {
		t.Fatalf("the new website: %q", s)
	}
}

// A start removes what a load that did not end left next to the sent
// Caddyfile, and nothing else.
func TestIngressRemovesStagedFiles(t *testing.T) {
	data := t.TempDir()
	sent := app.SentCaddyfilePath(data)
	dir := filepath.Dir(sent)
	if err := os.MkdirAll(filepath.Join(dir, ".sent-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{sent, filepath.Join(dir, ".sent-123"), filepath.Join(dir, "other")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	app.RemoveStaged(data)
	app.RemoveStaged(filepath.Join(data, "none[")) // no data directory: nothing to do
	for f, want := range map[string]bool{sent: true, filepath.Join(dir, ".sent-123"): false, filepath.Join(dir, "other"): true, filepath.Join(dir, ".sent-dir"): true} {
		if _, err := os.Stat(f); (err == nil) != want {
			t.Fatalf("%s: there %v, want %v", f, err == nil, want)
		}
	}
}

// A command that only checks reads the file of schild.yaml when it has no
// access to the data directory, and says so. A start does not.
func TestIngressForCommandWithoutAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everywhere")
	}
	b := newReloadBench(t, block("shop.example"))
	cfg, data := b.App.Config(), b.data()
	locked := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(locked, "ingress"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(locked, "ingress"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(locked, "ingress"), 0o700) })
	ing, note, err := app.IngressForCommand(cfg, locked)
	if err != nil || ing == nil || !strings.Contains(note, "no access to the data directory") {
		t.Fatalf("%v, note %q", err, note)
	}
	if _, err := app.IngressFor(cfg, locked); err == nil {
		t.Fatal("the gateway reads the file without a word")
	}
	if _, note, err := app.IngressForCommand(cfg, data); err != nil || note != "" {
		t.Fatalf("with access: %v, note %q", err, note)
	}
}

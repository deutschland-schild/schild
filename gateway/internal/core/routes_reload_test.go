//go:build !release

package core_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// A route is set, then the operator adds a website to the Caddyfile. The
// reload serves both. (Before, the gateway kept the Caddyfile of the first
// route and never read the file of the operator again: the reload reported
// success and the new website was not served.)
func TestReloadReadsTheCaddyfileAfterARouteWasSet(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	b.write(groupCaddyfile + sentSite)
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"shop.example", "sent.example", "extra.example"} {
		if !b.served(host) {
			t.Errorf("after the reload %s is not served", host)
		}
	}
}

// A reload has no moment without the routes: requests for one run while the
// Caddyfile is loaded again and again, and every answer is the route's.
func TestReloadHasNoGapForARoute(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var asked, without atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				// 200 without the body of the backend: Caddy has no site for
				// the host. A connection that a reload cuts off is not it.
				code, body, err := tryHost("http://"+b.IngressAddr+"/", "extra.example")
				if err != nil {
					continue
				}
				asked.Add(1)
				if code == 200 && body != "app ok" {
					without.Add(1)
				}
			}
		})
	}
	for i := range 10 {
		text := groupCaddyfile
		if i%2 == 0 {
			text += sentSite
		}
		b.write(text)
		if _, err := b.Reload(); err != nil {
			t.Error(err)
		}
	}
	cancel()
	wg.Wait()
	if asked.Load() == 0 || without.Load() > 0 {
		t.Fatalf("%d of %d requests found no website for the route", without.Load(), asked.Load())
	}
}

// A route that is added, changed and removed reloads Caddy each time, and no request for
// another website is lost. The route is in schild.db and outlives a restart. (AC-14 of RFC-0174)
func TestAChangedRouteLosesNoRequest(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	ctx, cancel := context.WithCancel(context.Background())
	var asked atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				code, body, err := tryHost("http://"+b.IngressAddr+"/", "shop.example")
				asked.Add(1)
				if err != nil || code != 200 || body != "app ok" {
					t.Errorf("a request during a load of the routes: %d %q, %v", code, body, err)
					return
				}
			}
		})
	}
	for i := range 4 {
		r := benchRoute(b, "extra")
		r.Hosts = []string{fmt.Sprintf("extra%d.example", i)}
		if err := b.Gateway.PutRoute(context.Background(), r); err != nil {
			t.Error(err)
		}
		if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "more")); err != nil {
			t.Error(err)
		}
		if err := b.Gateway.DeleteRoute(context.Background(), "more"); err != nil {
			t.Error(err)
		}
	}
	cancel()
	wg.Wait()
	if asked.Load() < 10 {
		t.Fatalf("only %d requests ran", asked.Load())
	}
	if got := rawStoredRoutes(t, b.data()); len(got) != 1 || len(got["extra"]) != 1 {
		t.Fatalf("stored are %v, want the route that was not removed", got)
	}
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	again := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: b.Dir, Listeners: true, Caddyfile: groupCaddyfile}), t: t}
	if !again.served("extra3.example") {
		t.Fatal("the route is not served after a restart")
	}
}

// A routes.json in the data directory, which older versions kept, is not read.
func TestAnOldRoutesFileIsNotRead(t *testing.T) {
	dir := apptest.ShortDir(t)
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	const old = `[{"id":"old","hosts":["old.example"],"upstreams":["http://127.0.0.1:1"],"tls":"off"}]`
	if err := os.WriteFile(filepath.Join(data, "routes.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: groupCaddyfile}), t: t}
	b.Gateway.SyncRoutes()
	if list, err := b.Gateway.ListRoutes(); err != nil || len(list) != 0 {
		t.Fatalf("the gateway holds %v, %v", list, err)
	}
	if code, _ := b.body("old.example"); code == 502 {
		t.Fatal("the route of the old file runs")
	}
}

// A route opens no port that the Caddyfile does not open. The call is refused,
// and nothing changes.
func TestARouteOpensNoOtherPort(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	other := apptest.FreeAddr(t)
	r := benchRoute(b, "extra")
	r.Hosts = []string{"extra.example:" + strings.TrimPrefix(other, "127.0.0.1:")}
	if err := b.Gateway.PutRoute(context.Background(), r); err == nil || !strings.Contains(err.Error(), "the listen addresses change") {
		t.Fatalf("got %v", err)
	}
	if _, held, _ := b.Gateway.GetRoute("extra"); held {
		t.Fatal("the refused route is held")
	}
	if c, err := net.Dial("tcp", other); err == nil {
		_ = c.Close()
		t.Fatal("the port of the refused route is open")
	}
	if !b.served("shop.example") {
		t.Fatal("the website of the Caddyfile is gone")
	}
}

// tryHost is getHost that gives up at the first error.
func tryHost(url, host string) (int, string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	req.Header.Set("Accept", "text/html")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

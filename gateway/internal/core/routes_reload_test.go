//go:build !release

package core_test

import (
	"context"
	"io"
	"net"
	"net/http"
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

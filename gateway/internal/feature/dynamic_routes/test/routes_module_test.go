//go:build !release

package test

import (
	"context"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	dynamic_routes "github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/impl"
)

// TestRouteCallOutlivesItsModule (RFC-0153): the load of a call ends the module
// that serves the call. The call gets its answer, the module after it has the
// route, and so has the one after `schild reload`. What is set through an
// instance that is over is seen by the one that runs.
func TestRouteCallOutlivesItsModule(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	b.Login()
	module := func() *dynamic_routes.DynamicRoutesService {
		return apptest.ModuleOf[*dynamic_routes.DynamicRoutesService](b.Gateway)
	}
	first := module()
	if code, body := b.API("PUT", "/routes/extra", reload_bench.BenchRoute(b, "extra")); code != 200 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	second := module()
	if second == first {
		t.Fatal("the load of the route made no new module")
	}
	if !b.Served("extra.example") {
		t.Fatal("the route is not served")
	}
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	third := module()
	if third == second {
		t.Fatal("the reload made no new module")
	}
	if _, held, err := third.Get("extra"); !held || err != nil {
		t.Fatalf("the route after the reload: held %v, %v", held, err)
	}
	if err := first.Put(context.Background(), reload_bench.BenchRoute(b, "late")); err != nil {
		t.Fatalf("a call through the module of the first config: %v", err)
	}
	if list, err := module().List(); err != nil || len(list) != 2 || !b.Served("late.example") {
		t.Fatalf("after it: %d routes, %v, served %v; want both routes", len(list), err, b.Served("late.example"))
	}
	if code, body := b.API("DELETE", "/routes/extra", nil); code != 204 || b.Served("extra.example") {
		t.Fatalf("DELETE: %d %s, still served: %v", code, body, b.Served("extra.example"))
	}
	// The module of the first config held the route. It does not bring it back.
	if err := first.Put(context.Background(), reload_bench.BenchRoute(b, "again")); err != nil {
		t.Fatal(err)
	}
	if _, held, err := module().Get("extra"); held || err != nil || b.Served("extra.example") {
		t.Fatalf("a call through the first module: the removed route is held %v, %v, served %v", held, err, b.Served("extra.example"))
	}
}

// The look finds that other routes run than the gateway holds, and loads them.
// This load too ends the module whose look makes it.
func TestLookLoadsTheRoutesAndEndsItsModule(t *testing.T) {
	dir := apptest.ShortDir(t)
	late := reload_bench.TestRoute("late", "http://127.0.0.1:1")
	b := &reload_bench.ReloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: reload_bench.GroupCaddyfile, BeforeLoops: func(*core.Gateway) {
		// The first config is made, and no look ran yet.
		writeRoutes(t, dir, late)
	}}), T: t}
	first := apptest.ModuleOf[*dynamic_routes.DynamicRoutesService](b.Gateway)
	b.WaitFor("the look loads the route", func() bool { code, _ := b.Body("late.example"); return code == 502 })
	if apptest.ModuleOf[*dynamic_routes.DynamicRoutesService](b.Gateway) == first {
		t.Fatal("the load made no new module")
	}
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(context.Background(), reload_bench.BenchRoute(b, "extra")); err != nil || !b.Served("extra.example") {
		t.Fatalf("a route after it: %v, served %v", err, b.Served("extra.example"))
	}
}

// A reload reads schild.db, and the file holds other routes than the gateway:
// somebody changed it. The look of the new config finds that, and loads the
// routes the gateway holds.
func TestLookAfterAReloadWithOtherRoutes(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	if err := apptest.DynamicRoutesOf(b.Gateway).Put(context.Background(), reload_bench.BenchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	apptest.DynamicRoutesOf(b.Gateway).Look() // this config knows what runs
	writeRoutes(t, b.Dir)
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	b.WaitFor("the look loads the route again", func() bool { return b.Served("extra.example") })
}

// The text behind the Caddyfile is there before Caddy reads it: the adapter, in
// the process of `schild reload`, has no module of a config to ask.
func TestAdapterAddsTheRoutes(t *testing.T) {
	b := reload_bench.StartReloadBench(t, reload_bench.GroupCaddyfile)
	r := reload_bench.TestRoute("extra", b.Backend.URL)
	writeRoutes(t, b.Dir, r)
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, _, additional := b.Gateway.IngressInForce(); additional != routes.RenderCaddyfile([]routes.Route{r}) {
		t.Fatalf("behind the Caddyfile runs\n%s", additional)
	}
}

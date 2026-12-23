//go:build !release

package core_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	dynamic_routes "github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/impl"
)

// TestRouteCallOutlivesItsModule (RFC-0153): the load of a call ends the module
// that serves the call. The call gets its answer, the module after it has the
// route, and so has the one after `schild reload`. What is set through an
// instance that is over is seen by the one that runs.
func TestRouteCallOutlivesItsModule(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	b.Login()
	module := func() *dynamic_routes.DynamicRoutesService {
		return core.RunningModule[*dynamic_routes.DynamicRoutesService](t, b.Gateway)
	}
	first := module()
	if code, body := b.API("PUT", "/routes/extra", benchRoute(b, "extra")); code != 200 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	second := module()
	if second == first {
		t.Fatal("the load of the route made no new module")
	}
	if !b.served("extra.example") {
		t.Fatal("the route is not served")
	}
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	third := module()
	if third == second {
		t.Fatal("the reload made no new module")
	}
	if _, held, err := third.GetRoute("extra"); !held || err != nil {
		t.Fatalf("the route after the reload: held %v, %v", held, err)
	}
	if err := first.PutRoute(context.Background(), benchRoute(b, "late")); err != nil {
		t.Fatalf("a call through the module of the first config: %v", err)
	}
	if list, err := module().ListRoutes(); err != nil || len(list) != 2 || !b.served("late.example") {
		t.Fatalf("after it: %d routes, %v, served %v; want both routes", len(list), err, b.served("late.example"))
	}
	if code, body := b.API("DELETE", "/routes/extra", nil); code != 204 || b.served("extra.example") {
		t.Fatalf("DELETE: %d %s, still served: %v", code, body, b.served("extra.example"))
	}
	// The module of the first config held the route. It does not bring it back.
	if err := first.PutRoute(context.Background(), benchRoute(b, "again")); err != nil {
		t.Fatal(err)
	}
	if _, held, err := module().GetRoute("extra"); held || err != nil || b.served("extra.example") {
		t.Fatalf("a call through the first module: the removed route is held %v, %v, served %v", held, err, b.served("extra.example"))
	}
}

// The look finds that other routes run than the gateway holds, and loads them.
// This load too ends the module whose look makes it.
func TestLookLoadsTheRoutesAndEndsItsModule(t *testing.T) {
	dir := apptest.ShortDir(t)
	late := testRoute("late", "http://127.0.0.1:1")
	b := &reloadBench{Harness: apptest.New(t, apptest.Options{Dir: dir, Listeners: true, Caddyfile: groupCaddyfile, BeforeLoops: func(*core.Gateway) {
		// The first config is made, and no look ran yet.
		writeRoutes(t, dir, late)
	}}), t: t}
	first := core.RunningModule[*dynamic_routes.DynamicRoutesService](t, b.Gateway)
	b.WaitFor("the look loads the route", func() bool { code, _ := b.body("late.example"); return code == 502 })
	if core.RunningModule[*dynamic_routes.DynamicRoutesService](t, b.Gateway) == first {
		t.Fatal("the load made no new module")
	}
	if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "extra")); err != nil || !b.served("extra.example") {
		t.Fatalf("a route after it: %v, served %v", err, b.served("extra.example"))
	}
}

// A reload reads routes.json, and the file holds other routes than the gateway:
// somebody changed it. The look of the new config finds that, and loads the
// routes the gateway holds.
func TestLookAfterAReloadWithOtherRoutes(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	if err := b.Gateway.PutRoute(context.Background(), benchRoute(b, "extra")); err != nil {
		t.Fatal(err)
	}
	b.Gateway.SyncRoutes() // this config knows what runs
	if err := os.WriteFile(filepath.Join(b.data(), "routes.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	b.WaitFor("the look loads the route again", func() bool { return b.served("extra.example") })
}

// The text behind the Caddyfile is there before Caddy reads it: the adapter, in
// the process of `schild reload`, has no module of a config to ask.
func TestAdapterAddsTheRoutes(t *testing.T) {
	b := startReloadBench(t, groupCaddyfile)
	r := testRoute("extra", b.Backend.URL)
	raw := []byte(`[{"id":"extra","hosts":["extra.example"],"upstreams":["` + b.Backend.URL + `"],"tls":"off"}]`)
	if err := os.WriteFile(filepath.Join(b.data(), "routes.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, _, additional := b.Gateway.IngressInForce(); additional != routes.RenderCaddyfile([]routes.Route{r}) {
		t.Fatalf("behind the Caddyfile runs\n%s", additional)
	}
}

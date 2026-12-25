package caddymodule

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// A start brings the exceptions in schild.db in force. A client that is released during a
// reload is released for both configs.
func TestConfigsShareTheReleasedClients(t *testing.T) {
	database, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	stored, added, now := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8"), time.Now()
	if err := database.AddException(t.Context(), store.Exception{IP: stored.String(), Sources: []decisions.Source{decisions.CRS}, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Log: slog.New(slog.DiscardHandler)}
	newConfig := func() (released released_clients.EditsReleasedClients, end func()) {
		t.Helper()
		c, end := test_config.New(t, core)
		service, err := new(ReleasedClientsServiceFactory).Build(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := test_config.Load(t, service, test_config.Storage(database)); err != nil {
			t.Fatal(err)
		}
		return service.(released_clients.EditsReleasedClients), end
	}
	before, endBefore := newConfig()
	if !before.Has(stored, decisions.CRS, now) || before.Has(stored, decisions.AnyBehaviour, now) || !before.Running(stored, now) {
		t.Error("the stored exception is not the one in force")
	}
	after, endAfter := newConfig()
	before.Add(added, []decisions.Source{decisions.CRS}, now.Add(time.Hour))
	if !after.Has(added, decisions.CRS, now) {
		t.Error("the new config does not know whom the one before released")
	}
	endBefore()
	if err := after.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after.Has(added, decisions.CRS, now) || !after.Has(stored, decisions.CRS, now) {
		t.Error("Reload does not take what is stored in place of all others")
	}
	endAfter()
}

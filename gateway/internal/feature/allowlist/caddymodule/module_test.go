package caddymodule

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	allowlist "github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// The configs of a gateway share one list as long as one of them is there, and
// a gateway that starts later on the same database reads its own.
func TestConfigsShareTheList(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	core := modules.SchildCore{Gateway: new(modules.GatewayIdentity), Log: slog.New(slog.DiscardHandler), Started: time.Now()}
	newConfig := func() (end func(), state *allowlist.AllowlistState) {
		t.Helper()
		c, end := test_config.New(t, core)
		r, err := new(AllowlistServiceFactory).Build(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := test_config.Load(t, r, test_config.Storage(st)); err != nil {
			t.Fatal(err)
		}
		return end, r.(*allowlist.AllowlistService).AllowlistState
	}
	endFirst, l := newConfig()
	endSecond, l2 := newConfig()
	endFirst()
	endThird, l3 := newConfig()
	if l2 != l || l3 != l {
		t.Error("a reload made a new list")
	}
	endSecond()
	endThird()
	endLater, l4 := newConfig()
	if l4 == l {
		t.Error("the list outlived its gateway")
	}
	endLater()
}

const office = `{"ip": "203.0.113.42", "label": "Office", "level": "no_block", "expires": "never"}`

// Caddy fills the module from its JSON.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*AllowlistServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.allowlist", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*AllowlistServiceFactory), nil
	}
	if m, err := load(`{"entries": [` + office + `]}`); err != nil || len(m.Entries) != 1 || m.Entries[0].IP != "203.0.113.42" {
		t.Errorf("%v, %+v", err, m)
	}
	if m, err := load(`{}`); err != nil || len(m.Entries) != 0 {
		t.Errorf("without settings: %v, %+v", err, m)
	}
	for _, refused := range []string{`{"entries": [{"ip": "203.0.113.42"}]}`, `{"no_such_key": 1}`, `[` + office + `]`} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

// `schild status` counts the entries of the config. A schild.yaml has none.
func TestCountConfigEntries(t *testing.T) {
	count := func(name, text string) (int, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return new(AllowlistServiceFactory).CountConfigEntries(path)
	}
	inCaddy := func(entries string) string {
		return `{"apps": {"schild": {"modules": {"allowlist": {"entries": [` + entries + `]}}}}}`
	}
	if n, err := count("caddy.json", inCaddy(office+", "+office)); err != nil || n != 2 {
		t.Errorf("%d, %v, want 2", n, err)
	}
	if n, err := count("schild.yaml", "config_version: 0\nnode_name: gw-1\nupstream: {url: \"http://127.0.0.1:9\"}\n"); err != nil || n != 0 {
		t.Errorf("schild.yaml: %d, %v, want 0", n, err)
	}
	if _, err := count("caddy.json", inCaddy(`{"ip": "203.0.113.42"}`)); err == nil || !strings.Contains(err.Error(), "allowlist.entries[0].label") {
		t.Errorf("a wrong entry: %v", err)
	}
}

package caddymodule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// Caddy fills the module from its JSON, with the defaults for what is not set.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*BotsServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.bots", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*BotsServiceFactory), nil
	}
	m, err := load(`{"verify": {"fcrdns": true}, "ranges_fetch": false}`)
	if err != nil {
		t.Fatal(err)
	}
	if !m.FCrDNSOn() || m.FetchOn() || m.Verify.Ranges == nil || !*m.Verify.Ranges {
		t.Errorf("settings %+v", m.BotsConfig)
	}
	// No key blocks a bot or enforces a robots.txt: this module only watches. And no
	// address goes to third parties but the resolver.
	for _, refused := range []string{`{"verify": {"fcrdns": "on"}}`, `{"block_ai_crawlers": true}`, `{"robots_txt": {"enforce": true}}`, `{"verify": {"whois": true}}`} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

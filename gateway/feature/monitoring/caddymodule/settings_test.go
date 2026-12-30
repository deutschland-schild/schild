package caddymodule

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/feature/monitoring/config"
)

// Caddy fills the module from its JSON, with the defaults for what is not set.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*MonitoringServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.monitoring", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*MonitoringServiceFactory), nil
	}
	m, err := load(`{"host": false, "keep": {"minute": "24h"}, "requests": {"max_size": 67108864}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !m.On() || m.HostOn() || m.Keep.Minute != caddy.Duration(24*time.Hour) || m.Keep.TenMinutes != config.DefaultKeepTenMinutes || m.StorageBounds().RequestsMaxSizeMB != 64 {
		t.Errorf("settings %+v", m.MonitoringConfig)
	}
	for _, refused := range []string{
		`{"enabled": true, "export": true}`, `{"enabled": "yes"}`, `{"host": 1}`,
		`{"keep": {"one_second_minutes": 5}}`,           // the resolutions are fixed
		`{"requests": {"raw_paths": ["shop.example"]}}`, // every record keeps the real path (D63)
		`{"requests": {"raw_paths": false}}`,
		`{"requests": {"store_ip": true}}`,      // no such switch
		`{"requests": {"query_strings": true}}`, // never stored
		`{"keep": {"minute": "169h"}}`,          // Check
	} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

package caddymodule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/feature/export/config"
)

// Caddy fills the module from its JSON, with the defaults for what is not set.
func TestSettingsFromCaddy(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	load := func(raw string) (*ExportServiceFactory, error) {
		m, err := ctx.LoadModuleByID("schild.export", json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return m.(*ExportServiceFactory), nil
	}
	m, err := load(`{"batch_size": 7, "nats": {"enabled": true, "urls": ["nats://127.0.0.1:9"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if m.BatchSize != 7 || !m.NATS.Enabled || m.QueueSize != config.DefaultQueueSize || m.NATS.SubjectPrefix != config.DefaultSubjectPrefix {
		t.Errorf("settings %+v", m.ExportConfig)
	}
	if m, err = load(`{}`); err != nil || m.Enabled() {
		t.Errorf("without settings: %v, enabled %v", err, m != nil && m.Enabled())
	}
	for _, refused := range []string{`{"nats": {"enabled": true}}`, `{"no_such_key": 1}`} {
		if _, err := load(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

package caddyplugin

import (
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// TestPluginDoesNotRegisterHetznerDNS ensures importing gateway/caddyplugin
// never registers dns.providers.hetzner (which lives in cmd/schild for the
// standalone binary), preventing module-ID collisions when operators combine
// Schild with their own caddy-dns plugin in xcaddy builds.
func TestPluginDoesNotRegisterHetznerDNS(t *testing.T) {
	for _, info := range caddy.GetModules("dns.providers") {
		if info.ID == "dns.providers.hetzner" {
			t.Fatalf("gateway/caddyplugin must not register %s (reserved for cmd/schild standalone binary)", info.ID)
		}
	}
}

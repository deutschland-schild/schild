//go:build release

package test

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// Release builds refuse the test profile (E5, ADR-0012). Test keys are refused by
// the module schild.server_check (the keys of agents); the gateway holds no other key (FEAT-17).
func TestReleaseRefusesTestProfile(t *testing.T) {
	settings := gateway_settings.GatewaySettings{Profile: gateway_settings.ProfileTest, NodeName: "rel"}
	settings.SetDefaults()
	if err := settings.Check(); err == nil || !strings.Contains(err.Error(), "test") {
		t.Fatalf("test profile accepted in a release build: %v", err)
	}
}

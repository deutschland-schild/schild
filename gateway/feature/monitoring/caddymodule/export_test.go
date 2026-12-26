package caddymodule

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
)

// HoldsState says whether a config still holds the counting of a gateway.
func HoldsState(t *testing.T, gateway *modules.GatewayIdentity) bool {
	return test_config.HoldsState(t, monitoringStates, gateway)
}

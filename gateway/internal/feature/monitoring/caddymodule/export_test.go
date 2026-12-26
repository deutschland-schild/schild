package caddymodule

import "github.com/deutschland-schild/schild/gateway/core/modules"

// References are the configs that hold the counting of a gateway.
func References(gateway *modules.GatewayIdentity) int {
	return monitoringStates.References(gateway)
}

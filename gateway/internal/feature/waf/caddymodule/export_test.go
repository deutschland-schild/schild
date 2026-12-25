package caddymodule

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// References are the configs that hold the rules of a gateway.
func References(gateway *modules.GatewayIdentity) int {
	return wafStates.References(gateway)
}

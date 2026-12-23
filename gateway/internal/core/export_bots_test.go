package core

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// GateBots is the bot catalogue the gate asks now.
func (gw *Gateway) GateBots() modules.BotMatcher { return gw.modules.Load().gate.Bots }

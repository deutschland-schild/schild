package core

import "github.com/deutschland-schild/schild/gateway/internal/feature/bots"

// GateBots is the bot catalogue the gate asks now.
func (gw *Gateway) GateBots() bots.BotMatcher { return gw.modules.Load().gate.Bots }

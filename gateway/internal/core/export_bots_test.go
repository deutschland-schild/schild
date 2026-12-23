package core

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// GateBots is the bot catalogue the gate asks now.
func (a *App) GateBots() modules.BotMatcher { return a.modules.Load().gate.Bots }

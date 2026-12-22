package app

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// The monitoring, the request ring, the dashboard and the agent API are no
// modules yet and live as long as the gateway. Here they get the bot catalogue
// of the config that runs, nil in a build without the module schild.bots.
// TEMPORARY: a module finds it itself (modules.Find).

// useBots hands b to those that are asked for each request.
func (a *App) useBots(b modules.Bots) {
	a.Monitor.UseBots(b)
	if a.Requests != nil {
		a.Requests.SetBots(b)
	}
}

// botDirectory is the catalogue for the pages.
func (a *App) botDirectory() reqring.BotDirectory { return a.modules.Load().bots }

func (a *App) robotsDisallowed(site string, bot uint16, path string) bool {
	b := a.modules.Load().bots
	return b != nil && b.RobotsDisallowed(site, bot, path)
}

// uaClass is the class of a user agent in the monitoring, also with the
// monitoring off.
func (a *App) uaClass(ua string) string { return monitoring.UAClass(a.modules.Load().bots, ua) }

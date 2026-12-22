package app

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/uaclass"
)

// The dashboard and the agent API are no modules yet and live as long as the
// gateway. Here they get the bot catalogue of the config that runs, nil in a
// build without the module schild.bots.
// TEMPORARY: a module finds it itself (modules.Find).

// botDirectory is the catalogue for the pages.
func (a *App) botDirectory() reqring.BotDirectory { return a.modules.Load().bots }

// uaClass is the class of a user agent in the monitoring, also with the
// monitoring off.
func (a *App) uaClass(ua string) string { return uaclass.Name(a.modules.Load().bots, ua) }

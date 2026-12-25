package impl

import (
	"errors"
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// CaddyfileOfStoredRoutes is the Caddyfile config of the routes in dataDir, which
// every start and reload puts behind the Caddyfile of the operator.
//
// It runs in the process of `schild reload` too, without the records of the
// group: the table holds the routes in the order of their records, so a
// route that shares a host with an earlier one is left out here as well
// (point 6 at the top of dynamic_routes_state.go).
//
// A gateway that starts for the first time has no schild.db and no routes. One that starts
// after an update upgrades schild.db only when its modules are built, which is later than
// this: it starts without the routes, and the look loads them.
func CaddyfileOfStoredRoutes(dataDir string) (string, error) {
	database, err := storage.OpenForReading(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if errors.Is(err, store.ErrNeedsUpgrade) {
		return "", errors.New("the routes are not read yet: the start upgrades schild.db first, and loads them a moment later")
	}
	if err != nil {
		return "", fmt.Errorf("the routes cannot be read: %w", err)
	}
	defer database.Close()
	rows, err := readStoredRoutes(database)
	if err != nil {
		return "", fmt.Errorf("the routes cannot be read: %w", err)
	}
	items, order := map[string]routes.Route{}, map[string]routeOrder{}
	for i, row := range rows {
		if row.breaksBounds != nil {
			continue // the gateway names it in its log (ensureRoutesLocked)
		}
		items[row.stored.ID], order[row.stored.ID] = row.route, routeOrder{hlc: uint64(i) + 1}
	}
	load, _ := resolveRoutes(items, order)
	return routes.RenderCaddyfile(load), nil
}

// LoadingSiteBlocks reports a load on its way. A reload in between would take the
// new route away again, and is refused.
func (m *DynamicRoutesState) LoadingSiteBlocks() bool { return m.changing.Load() }

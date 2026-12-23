package core

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// allowlist is the allowlist of the config that runs, nil in a build without
// the module: then no address is an own one.
func (gw *Gateway) allowlist() modules.EditsAllowlist {
	l, _, _ := modules.Find[modules.EditsAllowlist](gw.core()) // makeModules refuses two
	return l
}

// reloadAllowlist puts entries in force that were changed in schild.db.
func (gw *Gateway) reloadAllowlist(ctx context.Context) {
	if l := gw.allowlist(); l != nil {
		_ = l.Reload(ctx)
	}
}

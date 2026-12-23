package core

import (
	"context"
)

// reloadAllowlist puts entries in force that were changed in schild.db.
func (gw *Gateway) reloadAllowlist(ctx context.Context) {
	_ = gw.modules.Load().allowlist.Reload(ctx)
}

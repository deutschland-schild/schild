package core

import (
	"context"
)

// reloadAllowlist puts entries in force that were changed in schild.db.
func (gw *Gateway) reloadAllowlist(ctx context.Context) {
	if l := gw.modules.Load().allowlist; l != nil {
		_ = l.Reload(ctx)
	}
}

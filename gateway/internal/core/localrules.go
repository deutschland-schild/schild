package core

import (
	"context"
	"os"
)

// ReloadOnSignal syncs rules.d on every signal of c (SIGHUP, ADR-0003). Signals
// that arrive during a sync wait in the buffer of c, so a burst costs one
// more build at most.
func (gw *Gateway) ReloadOnSignal(ctx context.Context, c <-chan os.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c:
			if r := gw.rules(); r != nil {
				r.ReloadLocal(ctx)
			}
		}
	}
}

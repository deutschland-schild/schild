package core

import (
	"context"
	"os"
)

// ReloadOnSignal has the modules read their files again on every signal of c (SIGHUP,
// ADR-0003). Signals that arrive meanwhile wait in the buffer of c, so a burst costs one more
// time at most.
func (gw *Gateway) ReloadOnSignal(ctx context.Context, c <-chan os.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c:
			for _, m := range gw.modules.Load().reloadsOnSignal {
				m.ReloadOnSignal(ctx)
			}
		}
	}
}

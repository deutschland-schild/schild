package core

import "context"

// StartLoop starts a loop of the gateway itself.
func (gw *Gateway) StartLoop(name string, f func(context.Context)) {
	gw.loops.Start(gw.loopsCtx, name, f)
}

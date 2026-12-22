package modules

import (
	"context"
	"net"
	"net/http"
	"time"
)

// stopWait is how long calls on their way may take after StopServer.
const stopWait = 10 * time.Second

// StopServer ends srv on a listener of SchildCore.Listen without waiting for calls on
// their way: they still get their answer. When it returns the port is free and
// the idle connections are closed, so the next call of a client that keeps
// connections open goes to the server of the new config.
func StopServer(ln net.Listener, srv *http.Server) {
	_ = ln.Close()
	done, cancel := context.WithCancel(context.Background())
	cancel()
	_ = srv.Shutdown(done) // closes what is idle, and waits for nothing
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), stopWait)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
	}()
}

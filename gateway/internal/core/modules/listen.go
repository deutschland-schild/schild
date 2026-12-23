package modules

import (
	"context"
	"net"
	"net/http"
	"time"
)

// stopWait is how long calls on their way may take after StopServer.
const stopWait = 10 * time.Second

// AnswersCalls is a module with a server of its own whose calls change something.
type AnswersCalls interface {
	// EndCalls is called once when the gateway ends, before any module stops: what
	// a call still writes, such as its audit entry, must be stored first. It takes
	// no new calls, ends those that wait for something new, and returns when the
	// others have their answer or ctx ends. A reload does not call it.
	EndCalls(ctx context.Context)
}

// HasOwnListener is a SchildServiceFactory (not a SchildService) whose service opens a
// listener with an address from its settings. The core refuses a config where a website
// or another listener of schild has that address (ADR-0007). It asks once the settings
// are checked and before Build: the adapter and `caddy validate` build no service.
type HasOwnListener interface {
	OwnListener() OwnListener
}

// OwnListener is a listener schild opens for itself, besides the ones of the websites.
type OwnListener struct {
	// Setting is the key of the address, as an error names it.
	Setting string
	// Address is host:port. Without one there is nothing to check.
	Address string
	// Opens: the settings switch it on. With false no other listener of schild may
	// have the address either, but a website may.
	Opens bool
}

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

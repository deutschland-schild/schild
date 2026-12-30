// Package own_listener opens and closes the listeners schild has for itself besides those
// of the websites, such as the one of the dashboard. During a reload the config before
// and the next one may listen on the same address, and no call is lost.
//
// Whether two listeners of one config have the same address is not checked here: the core
// does it before it builds a config (core.CheckModuleListeners).
package own_listener

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// ownListener is an open listener of this process.
type ownListener struct {
	net.Listener
	closeOnce sync.Once
	closeErr  error
}

// ownListeners are those open in this process. The addresses belong to the process, so
// the list does too: a second gateway in it is no other process.
var ownListeners = struct {
	mu   sync.Mutex
	open map[*ownListener]struct{}
}{open: map[*ownListener]struct{}{}}

// Listen opens a TCP listener. Two configs may listen on the same address: during a
// reload the old one still does.
//
// Caddy does that with SO_REUSEPORT, which lets a second process of the same user
// listen there too, and each gets a part of the calls. So a plain listener, which
// the system refuses then, tries the address first. It is refused as well while
// this process listens there: only then the try is left out. Caddy's own
// count (caddy.ListenerUsage) goes by the text of the address, and a reload may
// change 127.0.0.1 to 0.0.0.0 or localhost. A process that comes between the try
// and the listener is not noticed.
func Listen(addr string) (net.Listener, error) {
	na, err := caddy.ParseNetworkAddress(addr)
	if err != nil {
		return nil, err
	}
	ownListeners.mu.Lock()
	defer ownListeners.mu.Unlock()
	if !listensHere(na) {
		try, err := net.Listen(na.Network, na.JoinHostPort(0))
		if err != nil {
			return nil, err
		}
		_ = try.Close()
	}
	ln, err := na.Listen(context.Background(), 0, net.ListenConfig{})
	if err != nil {
		return nil, err
	}
	l := &ownListener{Listener: ln.(net.Listener)}
	ownListeners.open[l] = struct{}{}
	return l, nil
}

// listensHere: this process has the port of na on the same IP address, or one of the two
// is every address. The caller holds the lock.
func listensHere(na caddy.NetworkAddress) bool {
	next, err := net.ResolveTCPAddr(na.Network, na.JoinHostPort(0))
	if err != nil {
		return false
	}
	for l := range ownListeners.open {
		now, ok := l.Addr().(*net.TCPAddr)
		if ok && now.Port == next.Port && (now.IP.Equal(next.IP) || everyAddress(now.IP) || everyAddress(next.IP)) {
			return true
		}
	}
	return false
}

func everyAddress(ip net.IP) bool { return ip == nil || ip.IsUnspecified() }

// Close may be called more than once: Caddy would count each call.
func (l *ownListener) Close() error {
	l.closeOnce.Do(func() {
		ownListeners.mu.Lock()
		defer ownListeners.mu.Unlock()
		delete(ownListeners.open, l)
		l.closeErr = l.Listener.Close()
	})
	return l.closeErr
}

// stopWait is how long calls on their way may take after StopServer.
const stopWait = 10 * time.Second

// StopServer ends srv on a listener of Listen without waiting for calls on their way: they
// still get their answer. When it returns the port is free and the idle connections are
// closed, so the next call of a client that keeps connections open goes to the server of
// the new config.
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

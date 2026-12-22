package caddyplugin

import (
	"context"
	"net"
	"sync"

	"github.com/caddyserver/caddy/v2"
)

// moduleListener is a listener of a module.
type moduleListener struct {
	net.Listener
	closeOnce sync.Once
	closeErr  error
}

// moduleListeners are those open in this process.
var moduleListeners = struct {
	mu   sync.Mutex
	open map[*moduleListener]struct{}
}{open: map[*moduleListener]struct{}{}}

// listen opens a TCP listener for a module. Two configs may listen on the same
// address: during a reload the old one still does.
//
// Caddy does that with SO_REUSEPORT, which lets a second process of the same user
// listen there too, and each gets a part of the calls. So a plain listener, which
// the system refuses then, tries the address first. It is refused as well while a
// module of this process listens there: only then the try is left out. Caddy's own
// count (caddy.ListenerUsage) goes by the text of the address, and a reload may
// change 127.0.0.1 to 0.0.0.0 or localhost. A process that comes between the try
// and the listener is not noticed.
func listen(addr string) (net.Listener, error) {
	na, err := caddy.ParseNetworkAddress(addr)
	if err != nil {
		return nil, err
	}
	moduleListeners.mu.Lock()
	defer moduleListeners.mu.Unlock()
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
	l := &moduleListener{Listener: ln.(net.Listener)}
	moduleListeners.open[l] = struct{}{}
	return l, nil
}

// listensHere: a module of this process has the port of na on the same IP address,
// or one of the two is every address. The caller holds the lock.
func listensHere(na caddy.NetworkAddress) bool {
	next, err := net.ResolveTCPAddr(na.Network, na.JoinHostPort(0))
	if err != nil {
		return false
	}
	for l := range moduleListeners.open {
		now, ok := l.Addr().(*net.TCPAddr)
		if ok && now.Port == next.Port && (now.IP.Equal(next.IP) || everyAddress(now.IP) || everyAddress(next.IP)) {
			return true
		}
	}
	return false
}

func everyAddress(ip net.IP) bool { return ip == nil || ip.IsUnspecified() }

// Close may be called more than once: Caddy would count each call.
func (l *moduleListener) Close() error {
	l.closeOnce.Do(func() {
		moduleListeners.mu.Lock()
		defer moduleListeners.mu.Unlock()
		delete(moduleListeners.open, l)
		l.closeErr = l.Listener.Close()
	})
	return l.closeErr
}

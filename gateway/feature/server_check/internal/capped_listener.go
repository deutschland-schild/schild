package internal

import (
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// cappedListener closes connections over the per-peer cap at accept time.
// At the global cap it first closes the oldest connection that is still
// waiting for its request headers (TLS handshake, slow headers, idle
// keep-alive) and older than minWaitBeforeEviction; only when there is none is the
// new connection closed. So many addresses that each hold their share of
// half-open connections (distributed slowloris) cannot lock agents out:
// a new connection always replaces the oldest waiting one, and a request
// whose headers are complete is never evicted.
type cappedListener struct {
	net.Listener
	*openConnections
}

// openConnections are what a cappedListener counts. During a reload
// the listeners of both configs count here.
type openConnections struct {
	max, perPeer int

	mu    sync.Mutex
	open  int
	peers map[string]int
	conns map[*cappedConnection]struct{}
	// dropped counts refused connections, evicted the waiting connections
	// closed for a new one (tests, logs).
	dropped, evicted int64
	now              func() time.Time
}

type cappedConnection struct {
	net.Conn
	l        *openConnections
	key      string
	released atomic.Bool
	// state: connWaiting (TLS handshake, headers, idle keep-alive),
	// connBusy (headers complete, request served: http.StateActive) or
	// connEvicted; since: when the connection started waiting (accept, or
	// the end of the last request of a keep-alive connection).
	state atomic.Int32
	since atomic.Int64
}

const (
	connWaiting int32 = iota
	connBusy
	connEvicted
)

// minWaitBeforeEviction: a connection that has not sent complete request headers for
// at least this long may be closed to make room for a new one when the
// global cap is reached. An agent needs a few milliseconds for the TLS
// handshake and its headers, so it is never the oldest waiting connection.
const minWaitBeforeEviction = 500 * time.Millisecond

func newOpenConnections(max, perPeer int) *openConnections {
	return &openConnections{max: max, perPeer: perPeer, peers: map[string]int{}, conns: map[*cappedConnection]struct{}{}, now: time.Now}
}

func (l *cappedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key := peerKeyOf(c.RemoteAddr().String())
		now := l.now()
		l.mu.Lock()
		if l.peers[key] >= l.perPeer {
			l.dropped++
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		var victim *cappedConnection
		if l.open >= l.max {
			if victim = l.evictOldestWaiting(now); victim == nil {
				l.dropped++
				l.mu.Unlock()
				_ = c.Close()
				continue
			}
			l.evicted++
		}
		lc := &cappedConnection{Conn: c, l: l.openConnections, key: key}
		lc.since.Store(now.UnixNano())
		l.open++
		l.peers[key]++
		l.conns[lc] = struct{}{}
		l.mu.Unlock()
		if victim != nil {
			_ = victim.Conn.Close()
		}
		return lc, nil
	}
}

// evictOldestWaiting picks the oldest connection without complete request
// headers that waits for at least minWaitBeforeEviction, marks it evicted and
// releases its slot; the caller closes it after unlocking. nil when there
// is none. Caller holds l.mu.
func (l *openConnections) evictOldestWaiting(now time.Time) *cappedConnection {
	limit := now.Add(-minWaitBeforeEviction).UnixNano()
	for tries := 0; tries < 4; tries++ {
		var best *cappedConnection
		var bestSince int64
		for c := range l.conns {
			if c.state.Load() != connWaiting {
				continue
			}
			if s := c.since.Load(); s <= limit && (best == nil || s < bestSince) {
				best, bestSince = c, s
			}
		}
		if best == nil {
			return nil
		}
		// Lost the race against its request headers: it is busy now, try
		// the next one.
		if !best.state.CompareAndSwap(connWaiting, connEvicted) {
			continue
		}
		best.released.Store(true)
		l.releaseLocked(best)
		return best
	}
	return nil
}

func (l *openConnections) releaseLocked(c *cappedConnection) {
	l.open--
	if l.peers[c.key]--; l.peers[c.key] <= 0 {
		delete(l.peers, c.key)
	}
	delete(l.conns, c)
}

func (l *openConnections) release(c *cappedConnection) {
	if !c.released.CompareAndSwap(false, true) {
		return
	}
	l.mu.Lock()
	l.releaseLocked(c)
	l.mu.Unlock()
}

func (c *cappedConnection) Close() error {
	err := c.Conn.Close()
	c.l.release(c)
	return err
}

// trackConnState is the http.Server ConnState hook of the agent listener:
// it marks which connections are serving a request (never evicted) and
// which are waiting for headers.
func trackConnState(c net.Conn, s http.ConnState) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	lc, ok := c.(*cappedConnection)
	if !ok {
		return
	}
	switch s {
	case http.StateActive:
		lc.state.CompareAndSwap(connWaiting, connBusy)
	case http.StateIdle:
		lc.since.Store(lc.l.now().UnixNano())
		lc.state.CompareAndSwap(connBusy, connWaiting)
	}
}

// peerKey is the rate and connection key of a remote address: the IPv4
// address, or the /64 prefix of an IPv6 address (one host usually owns a
// whole /64, so per-address keys would be free to multiply).
func peerKey(r *http.Request) string { return peerKeyOf(r.RemoteAddr) }

func peerKeyOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		h = addr
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return h
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

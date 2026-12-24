package request_path

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
)

// openStreams counts the WebSockets that run, by website. A reload leaves them open for a
// while (for_caddy_config.KeepStreams), on the config they began with, and an operator
// wants to know how many of those are left.
type openStreams struct {
	mu  sync.Mutex
	all map[*openStream]struct{}
}

// openStream is a WebSocket from its handshake to its end. Only a request that asks for one
// has it.
type openStream struct {
	streams *openStreams
	metrics *metrics.Metrics
	website string
	mods    *Modules                 // of the config it began with
	running *atomic.Pointer[Modules] // of the config that runs
	// extendedConnect: over HTTP/2 or HTTP/3, where the answer 200 begins it.
	extendedConnect bool

	open, onReplacedConfig bool // under streams.mu
	// goingAway: the proxy told the client that it ends the stream (noteWritten).
	goingAway atomic.Bool
}

// goingAway is the frame Caddy's reverse_proxy writes to the client when it ends a
// WebSocket because its config was replaced: close with the code 1001. It writes it at no
// other time and in a write of its own.
var goingAway = [4]byte{0x88, 0x02, 0x03, 0xE9}

// asksForWebSocket reports whether r is a handshake that reverse_proxy may turn into a
// WebSocket, over HTTP/1.1 or as an extended CONNECT. Ask it after dropTunnelUpgrades.
func asksForWebSocket(r *http.Request) bool {
	return len(r.Header["Upgrade"]) > 0 || isExtendedConnect(r)
}

// isExtendedConnect: HTTP/2 has the protocol as a header, quic-go puts it into Proto.
func isExtendedConnect(r *http.Request) bool {
	if r.Method != http.MethodConnect {
		return false
	}
	return r.ProtoMajor == 2 && r.Header.Get(":protocol") == "websocket" || r.ProtoMajor == 3 && r.Proto == "websocket"
}

// followStream has the request counted as a stream once its handshake succeeds. The caller calls end
// on the result. It is nil when an evaluation further up the chain follows the request.
func (g *Gate) followStream(r *http.Request, state *requestState) *openStream {
	if g.Metrics == nil || !asksForWebSocket(r) || !state.recheck.TakeStream() {
		return nil
	}
	s := &openStream{streams: &g.streams, metrics: g.Metrics, website: state.Facts.Website,
		mods: state.mods, running: &g.mods, extendedConnect: isExtendedConnect(r)}
	state.sw.stream = s
	return s
}

// begin counts the stream.
func (s *openStream) begin() {
	s.streams.mu.Lock()
	defer s.streams.mu.Unlock()
	if s.open {
		return
	}
	s.open = true
	if s.streams.all == nil {
		s.streams.all = map[*openStream]struct{}{}
	}
	s.streams.all[s] = struct{}{}
	s.metrics.StreamsOpen.WithLabelValues(s.website).Inc()
	if s.mods != s.running.Load() {
		s.replaced()
	}
}

// replaced notes that the config of the stream runs no more. Called with the lock.
func (s *openStream) replaced() {
	if !s.onReplacedConfig {
		s.onReplacedConfig = true
		s.metrics.StreamsOnReplacedConfig.WithLabelValues(s.website).Inc()
	}
}

// end is called when the request ended, also for a handshake that failed.
func (s *openStream) end() {
	s.streams.mu.Lock()
	defer s.streams.mu.Unlock()
	if !s.open {
		return
	}
	s.open = false
	delete(s.streams.all, s)
	s.metrics.StreamsOpen.WithLabelValues(s.website).Dec()
	if !s.onReplacedConfig {
		return
	}
	s.metrics.StreamsOnReplacedConfig.WithLabelValues(s.website).Dec()
	if s.goingAway.Load() {
		s.metrics.StreamsEndedByReload.WithLabelValues(s.website).Inc()
	}
}

// noteWritten looks at what goes to the client. An application that sends the same frame
// itself counts too when its stream is on a replaced config: nothing tells the two apart.
func (s *openStream) noteWritten(b []byte) {
	if len(b) == len(goingAway) && [4]byte(b) == goingAway {
		s.goingAway.Store(true)
	}
}

// useModules puts next in place of the modules of the config before. Every open stream is
// on a replaced config from here on.
func (o *openStreams) useModules(running *atomic.Pointer[Modules], next *Modules) {
	o.mu.Lock()
	defer o.mu.Unlock()
	running.Store(next)
	for s := range o.all {
		s.replaced()
	}
}

// streamConn is the connection of a WebSocket over HTTP/1.1, which the server handed over.
type streamConn struct {
	net.Conn
	stream *openStream
}

func (c *streamConn) Write(b []byte) (int, error) {
	c.stream.noteWritten(b)
	return c.Conn.Write(b)
}

// CloseWrite is what reverse_proxy looks for when the application has ended its half.
func (c *streamConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}

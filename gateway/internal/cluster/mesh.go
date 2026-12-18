package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// The mesh: one listener per node, TLS 1.3 with the node keys, HTTP/2
// inside. Every node asks every other member for what it lacks with a call
// that waits for news (a long poll, as `schild firewall run` asks the
// gateway), so a change reaches a peer at once and one mechanism serves the
// push, the catch-up after an outage and the first sync of a new node.
//
// The files of the mesh:
//   - mesh.go: the transport itself: the listener and its routes, the TLS
//     client that talks to exactly one key, the removal error, the peer
//     struct and the outgoing loop of one member (runPeer and its helpers).
//   - mesh_rpc.go: the JSON helpers, the sync answering side (serveSync),
//     the once-only messages (Tell) and the questions (Ask).
//   - mesh_seek.go: how a node joins a group from its configuration (hello,
//     seek) and the status file for `schild cluster status`.

const (
	pathSync   = "/mesh/v0/sync"
	pathHello  = "/mesh/v0/hello"
	pathLock   = "/mesh/v0/lock"
	pathUnlock = "/mesh/v0/unlock"
	pathTell   = "/mesh/v0/tell"
	pathAsk    = "/mesh/v0/ask"
	// maxBatch bounds the records of one answer.
	maxBatch = 500
	maxBody  = 1 << 20
)

type syncRequest struct {
	Group  string            `json:"group"`
	Vector map[string]uint64 `json:"vector"`
	WaitMS int               `json:"wait_ms"`
}

type syncResponse struct {
	// Vector is how far the answering node is, per origin.
	Vector map[string]uint64 `json:"vector"`
	// Covered is how far this answer brings the asking node, per origin.
	Covered map[string]uint64 `json:"covered"`
	Records []json.RawMessage `json:"records"`
	More    bool              `json:"more"`
	// InStep: the answering node is in step with its group, or was within
	// EntryTombstoneKeep. Only such an answer makes the caller in step
	// (runPeer), so two fresh nodes do not call each other in step with
	// nothing.
	InStep bool `json:"in_step"`
}

func (n *Node) listen() (*http.Server, net.Listener, error) {
	if err := n.Bind(); err != nil {
		return nil, nil, err
	}
	ln := n.takeListener()
	if n.wrapListener != nil {
		ln = n.wrapListener(ln)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+pathSync, n.serveSync)
	mux.HandleFunc("POST "+pathHello, n.serveHello)
	mux.HandleFunc("POST "+pathLock, n.serveLock)
	mux.HandleFunc("POST "+pathUnlock, n.serveUnlock)
	mux.HandleFunc("POST "+pathTell, n.serveTell)
	mux.HandleFunc("POST "+pathAsk, n.serveAsk)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, HTTP2: meshPings(),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{n.cert},
			// Any certificate may connect; the handlers decide by its key
			// (a member for sync, a member record with the admission of the
			// group secret for hello).
			ClientAuth: tls.RequireAnyClientCert},
		// Handshakes of strangers are no news for the operator's log.
		ErrorLog: slog.NewLogLogger(n.log.Handler(), slog.LevelDebug)}
	return srv, ln, nil
}

// meshPings makes both ends of a mesh connection watch it: after a second
// without a frame an HTTP/2 PING goes out, and a connection that does not
// answer within two more is closed. So a node that hangs or whose network
// went away is known as unreachable after about three seconds, without a
// heartbeat of its own and without waiting for a call to time out. The
// nodes keep one long-lived connection each way; this is the monitoring a
// WebSocket would give, with what HTTP/2 already has.
func meshPings() *http.HTTP2Config {
	return &http.HTTP2Config{SendPingTimeout: time.Second, PingTimeout: 2 * time.Second}
}

// client returns an HTTP client that talks to exactly one key: the check of
// the peer's certificate is the comparison of its key.
func meshClient(cert tls.Certificate, accept func(ed25519.PublicKey) bool, timeout time.Duration) *http.Client {
	tr := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConns: 2, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		HTTP2:       meshPings(),
		DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
			// Names and dates of the certificate mean nothing here; the key
			// is compared below.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if k, ok := peerKey(&cs); ok && accept(k) {
					return nil
				}
				return errors.New("cluster: the peer shows another key")
			}}}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// errRemoved: a member answered that this node is no member any more.
var errRemoved = errors.New("this node was removed from the group")

// headerGroup names the group of the node that answers 410: a node that
// moved to another group (a new group secret) may still be known as removed
// to a node of the group before, and that says nothing about the new one.
const headerGroup = "X-Schild-Group"

// removedError is errRemoved with the group the answering node spoke for;
// "" from a node that does not say.
type removedError struct{ group string }

func (e *removedError) Error() string        { return errRemoved.Error() }
func (e *removedError) Is(target error) bool { return target == errRemoved }

// removedHere reports whether err, the answer of a member this node called
// by its key, says that this node was removed from the group it is in now.
// An answer that names no group, or another one, says nothing about it.
func (n *Node) removedHere(err error) bool {
	var re *removedError
	return errors.As(err, &re) && re.group != "" && re.group == n.group
}

func (n *Node) noteRemoved() {
	if n.removed.CompareAndSwap(false, true) {
		// Kept over a restart: a node that later moves to another group
		// (move.go) takes nothing along from the one it was removed from.
		n.wmu.Lock()
		_, _ = n.db.Exec(`INSERT INTO meta(k, v) VALUES('removed', '1') ON CONFLICT(k) DO UPDATE SET v = excluded.v`)
		n.wmu.Unlock()
		n.log.Warn("cluster: this node was removed from its group. It serves with the state it has and shares nothing. To take it out for good: cluster.enabled false; to bring it back: delete its cluster directory and start schild again")
	}
}

func postJSON(ctx context.Context, c *http.Client, url string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		if resp.StatusCode == http.StatusGone {
			return &removedError{group: resp.Header.Get(headerGroup)}
		}
		return fmt.Errorf("%s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxAnswer+contract.MaxRecord+maxBody)).Decode(out)
}

// peer is the outgoing side toward one member.
type peer struct {
	id, name, address string
	cancel            context.CancelFunc
	done              chan struct{}

	key ed25519.PublicKey

	mu     sync.Mutex
	outOK  time.Time
	inOK   time.Time
	err    string
	behind uint64
	// inSeq is how far this peer said it is with the records of this node,
	// in its last call.
	inSeq uint64
	// held: its last answer put records off. fresh: it answered in full as
	// a node that is not in step (newGroup).
	held, fresh bool
	// telling: the kinds of Tell to this peer that are in flight;
	// tellClient keeps its connection.
	telling    map[string]bool
	tellClient *http.Client
	askClient  *http.Client
}

// syncPeers starts a loop for every gateway of the roster and stops the
// loops of members that are gone or moved.
func (n *Node) syncPeers(ctx context.Context) {
	n.rmu.RLock()
	members := n.roster.Members()
	n.rmu.RUnlock()
	want := map[string]contract.Member{}
	for _, e := range members {
		if !e.Removed && e.ID != n.id && e.Member.Role == contract.RoleGateway {
			want[e.ID] = e.Member
		}
	}
	n.pmu.Lock()
	defer n.pmu.Unlock()
	for id, p := range n.peers {
		if m, ok := want[id]; !ok || m.Address != p.address {
			p.cancel()
			delete(n.peers, id)
		}
	}
	for id, m := range want {
		if _, ok := n.peers[id]; ok {
			continue
		}
		key, _ := m.Key()
		pctx, cancel := context.WithCancel(ctx)
		p := &peer{id: id, name: m.Name, address: m.Address, key: key, cancel: cancel, done: make(chan struct{})}
		n.peers[id] = p
		go n.runPeer(pctx, p, key)
	}
}

func (n *Node) stopPeers() {
	n.pmu.Lock()
	ps := make([]*peer, 0, len(n.peers))
	for id, p := range n.peers {
		p.cancel()
		ps = append(ps, p)
		delete(n.peers, id)
	}
	n.pmu.Unlock()
	for _, p := range ps {
		<-p.done
	}
}

func (n *Node) seenIn(id string, own uint64) {
	n.pmu.Lock()
	p := n.peers[id]
	n.pmu.Unlock()
	if p != nil {
		p.mu.Lock()
		p.inOK = n.now()
		if own > p.inSeq {
			p.inSeq = own
		}
		p.mu.Unlock()
	}
}

// peerLoop is the state of one runPeer run.
type peerLoop struct {
	c       *http.Client
	backoff time.Duration
	// all: what a node that was away too long (Stale) asks this member
	// for until it is in step: everything from the first record on, since
	// it dropped what it held of the shared classes.
	all map[string]uint64
}

func (n *Node) runPeer(ctx context.Context, p *peer, key ed25519.PublicKey) {
	defer close(p.done)
	c := meshClient(n.cert, func(k ed25519.PublicKey) bool { return k.Equal(key) }, n.opts.Hold+5*time.Second)
	defer c.CloseIdleConnections()
	l := &peerLoop{c: c, backoff: 250 * time.Millisecond, all: map[string]uint64{}}
	for ctx.Err() == nil {
		if !l.round(ctx, n, p) {
			return
		}
	}
}

// pause waits d, or returns false when the peer's context ends first.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// round is one call of the loop: ask, take, evaluate. False ends the loop.
func (l *peerLoop) round(ctx context.Context, n *Node, p *peer) bool {
	vec, err := n.vectorNow()
	if err != nil {
		return pause(ctx, time.Second)
	}
	synced, stale := n.synced.Load(), n.stale.Load()
	hold := l.hold(n, p, synced)
	ask := vec
	full := !synced && stale
	if full {
		ask = l.all
	}
	resp, err := l.call(ctx, n, p, ask, hold)
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		return l.failed(ctx, n, p, err)
	}
	return l.apply(ctx, n, p, vec, ask, resp, full)
}

// hold is how long a call may wait. A node that is not in step yet asks
// without waiting: the member answers at once, also when it has nothing
// new, and the node knows what the group holds. Held, its readiness
// depended on whether the member happened to write something within the
// hold. A node whose records this member put off (a clock far behind) waits
// as usual, so it does not ask in a tight loop.
func (l *peerLoop) hold(n *Node, p *peer, synced bool) time.Duration {
	p.mu.Lock()
	wasHeld := p.held
	p.mu.Unlock()
	if !synced && !wasHeld {
		return 0
	}
	return n.opts.Hold
}

// call is one sync call to the member: the answer, or what failed.
func (l *peerLoop) call(ctx context.Context, n *Node, p *peer, ask map[string]uint64, hold time.Duration) (syncResponse, error) {
	var resp syncResponse
	err := postJSON(ctx, l.c, "https://"+p.address+pathSync, syncRequest{Group: n.group, Vector: ask, WaitMS: int(hold / time.Millisecond)}, &resp)
	return resp, err
}

// failed records a failed call, tells of a removal and waits before the
// next call. False ends the loop.
func (l *peerLoop) failed(ctx context.Context, n *Node, p *peer, err error) bool {
	if n.removedHere(err) {
		n.noteRemoved()
	}
	p.mu.Lock()
	p.err = err.Error()
	p.mu.Unlock()
	if !pause(ctx, l.backoff) {
		return false
	}
	l.backoff = min(l.backoff*2, 5*time.Second)
	return true
}

// apply takes what the answer brings and decides whether the node is in
// step. False ends the loop.
func (l *peerLoop) apply(ctx context.Context, n *Node, p *peer, vec, ask map[string]uint64, resp syncResponse, full bool) bool {
	l.backoff = 250 * time.Millisecond
	if full {
		n.retake.Add(1)
	}
	applied, held, err := n.takeRecords(resp.Records, resp.Covered, true)
	if full {
		n.retake.Add(-1)
		for o, seq := range resp.Covered {
			l.all[o] = max(l.all[o], seq)
		}
	}
	if err == nil {
		p.mu.Lock()
		p.held = held
		p.mu.Unlock()
	}
	n.noteSyncAnswer(p, resp, held, err)
	behind := behindOf(vec, resp.Vector)
	p.mu.Lock()
	p.outOK, p.err, p.behind = n.now(), "", behind
	if err != nil {
		p.err = err.Error()
	}
	p.mu.Unlock()
	return l.pauseAfter(ctx, n, resp, applied, held, err, full, ask)
}

// behindOf sums how far the member is ahead of vec, per origin.
func behindOf(mine, theirs map[string]uint64) uint64 {
	var behind uint64
	for o, seq := range theirs {
		if m := mine[o]; seq > m {
			behind += seq - m
		}
	}
	return behind
}

// noteSyncAnswer marks the node in step when nothing was put off, by this
// member or another: a node whose clock is far behind takes the records of
// the others a minute late, and must not call itself in step before it
// holds them. And only by the answer of a member that is in step, or as a
// node that was in step itself: two fresh nodes do not make each other in
// step with nothing, unless the whole group is new.
func (n *Node) noteSyncAnswer(p *peer, resp syncResponse, held bool, err error) {
	if err != nil || resp.More || held || n.heldAnywhere() {
		return
	}
	switch {
	case resp.InStep:
		n.markSynced(true)
	case n.inStepAnswer():
		n.markSynced(false)
	default:
		p.mu.Lock()
		p.fresh = true
		p.mu.Unlock()
		if n.newGroup() {
			n.markSynced(false)
		}
	}
}

// pauseAfter waits before the next call when the answer leaves a reason to:
// a member whose complete answer did not make this node in step (neither is
// in step yet) is asked again a second later; records that were sent and
// not applied come again with the next call at once. Unless the answer only
// crossed what this node took or wrote while the call waited (gotMeanwhile):
// the next call asks beyond those records, and a pause would keep the
// member's next record from this node for a second. Not in full mode: there
// the next call asks with what the member covered, and a member that sent
// records it does not cover would be asked for them again at once.
func (l *peerLoop) pauseAfter(ctx context.Context, n *Node, resp syncResponse, applied int, held bool, err error, full bool, ask map[string]uint64) bool {
	if ctx.Err() != nil {
		return false
	}
	waiting := err == nil && !resp.More && !n.synced.Load()
	if (err != nil || waiting) && !pause(ctx, time.Second) {
		return false
	}
	if err == nil && !waiting && applied == 0 && len(resp.Records) > 0 && (held || full || !n.gotMeanwhile(resp.Records, ask)) && !pause(ctx, notAppliedPause()) {
		return false
	}
	return true
}

// notAppliedPauseNS is how long a node waits before it asks a member again
// whose answer brought records and none it could apply.
var notAppliedPauseNS atomic.Int64 // set in init; a test lengthens it

func init() { notAppliedPauseNS.Store(int64(time.Second)) }

func notAppliedPause() time.Duration { return time.Duration(notAppliedPauseNS.Load()) }

// gotMeanwhile reports whether every record of an answer lies beyond the
// vector the call asked with and within the vector the node has now. Such
// an answer is in order and needs no pause: the member was right to send
// the records, and the node came by them while the call waited, or the
// take skipped them and raised the vector over them (a record it refused or
// cannot read). A node's
// own write comes back like this from every member that took it (the call
// to that member was on its way with the vector of before), and in a group
// of three or more a record comes from the member that wrote it and again
// from each member that hands it on. The next call asks with the vector of
// now, so a member that sent the same records once more would no longer
// pass here.
func (n *Node) gotMeanwhile(raws []json.RawMessage, asked map[string]uint64) bool {
	now, err := n.vectorNow()
	if err != nil {
		return false
	}
	for _, raw := range raws {
		var r struct {
			Origin string `json:"origin"`
			Seq    uint64 `json:"seq"`
		}
		if json.Unmarshal(raw, &r) != nil || r.Origin == "" || r.Seq <= asked[r.Origin] || r.Seq > now[r.Origin] {
			return false
		}
	}
	return true
}

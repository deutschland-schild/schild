package cluster

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// The answering and calling side of the mesh that is not the transport: the
// JSON helpers every mesh handler shares, the sync answering side (serveSync:
// a long poll that returns as soon as the asking node lacks something, or
// waits for news until it does), Tell, a message said once and never stored,
// and Ask, a question and its answer.

// readJSON reads one JSON request, bounded by maxBody.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := d.Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

// writeJSON answers with v, and with {} when v is nil: the answer of a
// message that carries nothing back.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if v == nil {
		_, _ = w.Write([]byte("{}"))
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

// The answering side of a sync.

func (n *Node) serveSync(w http.ResponseWriter, r *http.Request) {
	id, req, ok := n.syncCaller(w, r)
	if !ok {
		return
	}
	n.seenIn(id, req.Vector[n.id])
	wait := min(time.Duration(req.WaitMS)*time.Millisecond, n.opts.Hold)
	deadline := time.NewTimer(max(wait, 0))
	defer deadline.Stop()
	for {
		// Taken before the look at the store: news that comes while the
		// answer is built is not missed.
		news := n.waitNews()
		answer, state := n.syncAnswer(w, r, req, deadline, news)
		if state == syncEnded {
			return
		}
		if state == syncAnswered {
			writeJSON(w, *answer)
			return
		}
	}
}

// syncCaller checks the caller and reads the request; ok false: the answer
// was written already.
func (n *Node) syncCaller(w http.ResponseWriter, r *http.Request) (string, syncRequest, bool) {
	var req syncRequest
	key, ok := peerKey(r.TLS)
	if !ok {
		http.Error(w, "no key", http.StatusForbidden)
		return "", req, false
	}
	id, ok := n.activeKey(key, contract.RoleGateway)
	if !ok {
		n.refuse(w, key)
		return "", req, false
	}
	if !readJSON(w, r, &req) {
		return "", req, false
	}
	if req.Group != n.group {
		http.Error(w, "another group", http.StatusForbidden)
		return "", req, false
	}
	return id, req, true
}

// syncState is what a look at the store leaves serveSync to do.
type syncState int

const (
	// syncWait: news came before the deadline, ask the store again.
	syncWait syncState = iota
	// syncAnswered: the answer is ready, or the call ended.
	syncAnswered
	// syncEnded: the caller is gone.
	syncEnded
)

// syncAnswer is one look at the store: the answer when there is something
// to send or the wait ran out, or what the loop is to do next.
func (n *Node) syncAnswer(w http.ResponseWriter, r *http.Request, req syncRequest, deadline *time.Timer, news <-chan struct{}) (*syncResponse, syncState) {
	mine, err := n.vectorNow()
	if err != nil {
		http.Error(w, "store", http.StatusInternalServerError)
		return nil, syncEnded
	}
	recs, covered, more, err := n.afterOf(r.Context(), mine, req.Vector, maxBatch)
	if err != nil {
		http.Error(w, "store", http.StatusInternalServerError)
		return nil, syncEnded
	}
	if aheadOf(covered, req.Vector) {
		return n.syncReply(recs, covered, more), syncAnswered
	}
	// A command on the host writes into the same file and cannot wake this
	// call itself: watchStore does that for every call that waits, within
	// half a second. The wait ends on news (ask again), the end of the call,
	// or the deadline (answer with what there is).
	switch waitForNews(r.Context(), news, deadline) {
	case newsEnded:
		return nil, syncEnded
	case newsArrived:
		return nil, syncWait
	default:
		return n.syncReply(recs, covered, more), syncAnswered
	}
}

// syncReply is the answer to a sync call: the records and how far this node
// is, in its own vector.
func (n *Node) syncReply(recs []json.RawMessage, covered map[string]uint64, more bool) *syncResponse {
	vec, _ := n.vectorNow()
	if recs == nil {
		recs = []json.RawMessage{}
	}
	return &syncResponse{Vector: vec, Covered: covered, Records: recs, More: more, InStep: n.inStepAnswer()}
}

// aheadOf reports whether covered holds anything the asking node lacks:
// records go out rather than a wait.
func aheadOf(covered, asked map[string]uint64) bool {
	for o, seq := range covered {
		if seq > asked[o] {
			return true
		}
	}
	return false
}

// newsOutcome is what waiting for news left the caller with.
type newsOutcome int

const (
	// newsArrived: there is something new to look at.
	newsArrived newsOutcome = iota
	// newsExpired: the deadline passed without news.
	newsExpired
	// newsEnded: the caller is gone.
	newsEnded
)

// waitForNews waits for news, the end of the call or the deadline.
func waitForNews(ctx context.Context, news <-chan struct{}, deadline *time.Timer) newsOutcome {
	select {
	case <-ctx.Done():
		return newsEnded
	case <-news:
		return newsArrived
	case <-deadline.C:
		return newsExpired
	}
}

// Tell and OnTell carry what is said once and never stored: the counts a
// node saw in the last second. A peer that is away misses it; that costs a
// second of counting and nothing else.

type tellRequest struct {
	Kind string          `json:"kind"`
	Body json.RawMessage `json:"body"`
}

// maxTell bounds one message.
const maxTell = 1 << 20

// OnTell registers f for messages of a kind; from is the id of the sender.
func (n *Node) OnTell(kind string, f func(from string, body []byte)) {
	n.hmu.Lock()
	if n.tells == nil {
		n.tells = map[string]func(string, []byte){}
	}
	n.tells[kind] = f
	n.hmu.Unlock()
}

// Tell sends body to every gateway this node reached lately, each in its
// own goroutine with one second to answer, and returns at once. A peer that
// still works on the message before gets none.
func (n *Node) Tell(ctx context.Context, kind string, body []byte) {
	n.TellTo(ctx, nil, kind, body)
}

// TellTo is Tell to the gateways named by id only; nil means every one.
func (n *Node) TellTo(ctx context.Context, ids []string, kind string, body []byte) {
	if len(body) > maxTell {
		return
	}
	for _, p := range n.tellPeers(ids, kind) {
		go n.tellPeer(ctx, p, kind, body)
	}
}

// tellPeers is the peers a Tell goes to: those named by ids (nil: all)
// that answered lately and have no message of this kind in flight.
func (n *Node) tellPeers(ids []string, kind string) []*peer {
	n.pmu.Lock()
	defer n.pmu.Unlock()
	now := n.now()
	var to []*peer
	for id, p := range n.peers {
		if ids != nil && !slices.Contains(ids, id) {
			continue
		}
		p.mu.Lock()
		ok := p.aliveLocked(now)
		p.mu.Unlock()
		if ok && p.startTell(kind) {
			to = append(to, p)
		}
	}
	return to
}

// tellPeer sends one message to one peer, at most a second, and ends the
// flight of its kind whatever comes of it.
func (n *Node) tellPeer(ctx context.Context, p *peer, kind string, body []byte) {
	defer p.endTell(kind)
	c := p.teller(n.cert)
	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var out struct{}
	_ = postJSON(tctx, c, "https://"+p.address+pathTell, tellRequest{Kind: kind, Body: body}, &out)
}

// aliveLocked reports whether the peer answered its last call, and lately.
// A call that failed makes it unreachable at once: who keeps the locks and
// runs the group's jobs must not wait ten seconds for a node that is gone.
// Called with p.mu held.
func (p *peer) aliveLocked(now time.Time) bool {
	return p.err == "" && !p.outOK.IsZero() && now.Sub(p.outOK) < reachable
}

// startTell reports whether a message of this kind may go to the peer: one
// of a kind at a time, the kinds do not wait for each other.
func (p *peer) startTell(kind string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.telling[kind] {
		return false
	}
	if p.telling == nil {
		p.telling = map[string]bool{}
	}
	p.telling[kind] = true
	return true
}

func (p *peer) endTell(kind string) {
	p.mu.Lock()
	delete(p.telling, kind)
	p.mu.Unlock()
}

func (p *peer) teller(cert tls.Certificate) *http.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tellClient == nil {
		key := p.key
		p.tellClient = meshClient(cert, func(k ed25519.PublicKey) bool { return k.Equal(key) }, 2*time.Second)
	}
	return p.tellClient
}

func (n *Node) serveTell(w http.ResponseWriter, r *http.Request) {
	id, req, ok := n.rpcCaller(w, r)
	if !ok {
		return
	}
	n.hmu.Lock()
	f := n.tells[req.Kind]
	n.hmu.Unlock()
	if f != nil {
		f(id, req.Body)
	}
	writeJSON(w, nil)
}

// rpcCaller checks the gateway that calls with a Tell or an Ask and reads
// its request; ok false: the answer was written already.
func (n *Node) rpcCaller(w http.ResponseWriter, r *http.Request) (string, tellRequest, bool) {
	var req tellRequest
	key, ok := peerKey(r.TLS)
	if !ok {
		http.Error(w, "no key", http.StatusForbidden)
		return "", req, false
	}
	id, ok := n.activeKey(key, contract.RoleGateway)
	if !ok {
		n.refuse(w, key)
		return "", req, false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTell+4096))
	if err := d.Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return "", req, false
	}
	return id, req, true
}

// Ask and OnAsk are a question to one member and its answer: a node asks
// another for the events it wrote after a cursor. Like every call of the
// mesh it has a deadline, and the answer is input from outside.

// maxAnswerBody bounds the answer to an Ask.
const maxAnswerBody = 8 << 20

// OnAsk registers f for questions of a kind; from is the id of the asker.
func (n *Node) OnAsk(kind string, f func(from string, body []byte) ([]byte, error)) {
	n.hmu.Lock()
	if n.asks == nil {
		n.asks = map[string]func(string, []byte) ([]byte, error){}
	}
	n.asks[kind] = f
	n.hmu.Unlock()
}

// Reachable returns the gateways this node reached lately, by id.
func (n *Node) Reachable() []string {
	n.pmu.Lock()
	defer n.pmu.Unlock()
	now := n.now()
	var out []string
	for id, p := range n.peers {
		p.mu.Lock()
		if p.aliveLocked(now) {
			out = append(out, id)
		}
		p.mu.Unlock()
	}
	sort.Strings(out)
	return out
}

// PeerName is the name of a member, or its id.
func (n *Node) PeerName(id string) string {
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	for _, e := range n.roster.Members() {
		if e.ID == id {
			return e.Member.Name
		}
	}
	return id
}

// Ask sends a question to one member and returns its answer.
func (n *Node) Ask(ctx context.Context, peerID, kind string, body []byte) ([]byte, error) {
	n.pmu.Lock()
	p := n.peers[peerID]
	n.pmu.Unlock()
	if p == nil {
		return nil, errors.New("cluster: no such peer")
	}
	raw, err := json.Marshal(tellRequest{Kind: kind, Body: body})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+p.address+pathAsk, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.asker(n.cert).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{Kind: kind, Code: resp.StatusCode}
	}
	return readAskAnswer(resp.Body)
}

// readAskAnswer reads the answer of a member, bounded before it is read
// into memory.
func readAskAnswer(body io.Reader) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(body, maxAnswerBody+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxAnswerBody {
		return nil, errors.New("cluster: answer too large")
	}
	return out, nil
}

// StatusError is the answer of a member to an Ask that was not 200.
// http.StatusNotFound: the member does not know the kind (an earlier build).
type StatusError struct {
	Kind string
	Code int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("cluster: ask %s: %d %s", e.Kind, e.Code, http.StatusText(e.Code))
}

func (p *peer) asker(cert tls.Certificate) *http.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.askClient == nil {
		key := p.key
		p.askClient = meshClient(cert, func(k ed25519.PublicKey) bool { return k.Equal(key) }, 15*time.Second)
	}
	return p.askClient
}

func (n *Node) serveAsk(w http.ResponseWriter, r *http.Request) {
	id, req, ok := n.rpcCaller(w, r)
	if !ok {
		return
	}
	n.hmu.Lock()
	f := n.asks[req.Kind]
	n.hmu.Unlock()
	if f == nil {
		http.Error(w, "unknown kind", http.StatusNotFound)
		return
	}
	out, err := f(id, req.Body)
	if err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// A long answer travels compressed when the asking side takes that
	// (Go's HTTP client says so by itself and unpacks it, also the one of
	// earlier builds; it bounds what it reads after unpacking).
	if len(out) >= gzipFrom && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && !isBlock(out) {
		n.writeGzip(w, out)
		return
	}
	_, _ = w.Write(out)
}

// writeGzip answers with out compressed, one writer taken from the pool.
func (n *Node) writeGzip(w http.ResponseWriter, out []byte) {
	zw := gzipPool.Get().(*gzip.Writer)
	n.Compressed.Add(1)
	w.Header().Set("Content-Encoding", "gzip")
	zw.Reset(w)
	_, _ = zw.Write(out)
	_ = zw.Close()
	gzipPool.Put(zw)
}

// gzipFrom is the size from which an answer is compressed.
const gzipFrom = 2048

var gzipPool = sync.Pool{New: func() any {
	zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return zw
}}

// isBlock reports whether an answer is in a compact binary form already
// (it does not start like JSON): compressing it again costs more than it
// saves.
func isBlock(out []byte) bool {
	return len(out) > 0 && out[0] != '{' && out[0] != '['
}

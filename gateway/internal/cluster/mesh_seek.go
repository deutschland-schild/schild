package cluster

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// How a node set up by configuration (cluster.secret_file, cluster.peers)
// makes itself known to the peers it holds no member record for yet: the
// hello call, and how it weighs a member that says the node was removed.
// And the status file a running node writes for `schild cluster status`.

// helloRequest is how a node set up by configuration makes itself known:
// its own member record, which carries the admission of the group secret.
type helloRequest struct {
	Record json.RawMessage `json:"record"`
}

// helloResponse is the group and its member list.
type helloResponse struct {
	Group   string            `json:"group"`
	Records []json.RawMessage `json:"records"`
}

// serveHello takes the member record of a node that lets itself in with the
// group secret (cluster.secret_file), and answers with the member list. The
// caller needs no place in the group yet: its record proves it, and the
// answer holds only what every record of it proves by itself. The record is
// checked before anything is stored, and the call touches neither the
// readiness of this node nor what its syncs held back.
func (n *Node) serveHello(w http.ResponseWriter, r *http.Request) {
	key, ok := peerKey(r.TLS)
	if !ok {
		http.Error(w, "no key", http.StatusForbidden)
		return
	}
	var req helloRequest
	if !readJSON(w, r, &req) {
		return
	}
	rec, ok := n.helloRecord(key, req.Record)
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := n.reload(); err != nil {
		http.Error(w, "store", http.StatusInternalServerError)
		return
	}
	// The admission of the group secret, the signature and the clock first:
	// a caller that fails them stores nothing here.
	if !n.admitHello(rec) {
		n.refuse(w, key)
		return
	}
	if !n.IsMember(contract.NodeID(key)) && n.full() {
		http.Error(w, "the group is full", http.StatusConflict)
		return
	}
	if _, _, err := n.takeRecords([]json.RawMessage{req.Record}, nil, false); err != nil {
		http.Error(w, "store", http.StatusInternalServerError)
		return
	}
	if _, ok := n.activeKey(key, contract.RoleGateway); !ok {
		n.refuse(w, key)
		return
	}
	out, err := n.helloAnswer()
	if err != nil {
		http.Error(w, "store", http.StatusInternalServerError)
		return
	}
	writeJSON(w, out)
}

// helloRecord checks that raw is a member record of this very node: of the
// class and the key that made the call, live and in its own origin.
func (n *Node) helloRecord(key ed25519.PublicKey, raw json.RawMessage) (*contract.Record, bool) {
	var rec contract.Record
	id := contract.NodeID(key)
	if len(raw) > contract.MaxRecord || json.Unmarshal(raw, &rec) != nil || rec.Class != contract.ClassMembers || rec.ID != id || rec.Origin != id || rec.Deleted {
		return nil, false
	}
	return &rec, true
}

// admitHello checks what lets the caller in: the admission of the group
// secret, the signature and the clock, against the roster as it is now.
func (n *Node) admitHello(rec *contract.Record) bool {
	n.rmu.RLock()
	cerr := n.roster.Check(rec, n.now())
	n.rmu.RUnlock()
	return cerr == nil
}

// helloAnswer is the group and every member record this node holds.
func (n *Node) helloAnswer() (helloResponse, error) {
	_, raws, err := n.winners(contract.ClassMembers)
	if err != nil {
		return helloResponse{}, err
	}
	out := helloResponse{Group: n.group}
	for _, raw := range raws {
		out.Records = append(out.Records, raw)
	}
	return out, nil
}

// seek makes this node known at the configured peers it holds no member
// for yet, and takes their member lists. One round at a time; a peer that
// does not answer is asked again with the next round.
func (n *Node) seek(ctx context.Context) {
	if len(n.opts.Peers) == 0 || !n.seeking.CompareAndSwap(false, true) {
		return
	}
	todo := n.seekTargets()
	if len(todo) == 0 {
		n.seeking.Store(false)
		return
	}
	n.seekRound(ctx, todo)
}

// seekTargets is the configured peers this node knows no member record for,
// and the address of a removed member it asks again once a minute: a new
// node may come up under it.
func (n *Node) seekTargets() []string {
	n.rmu.RLock()
	known, gone := map[string]bool{}, map[string]bool{}
	for _, e := range n.roster.Members() {
		if e.Removed {
			gone[e.Member.Address] = true
		} else {
			known[e.Member.Address] = true
		}
	}
	n.rmu.RUnlock()
	now := n.now()
	var todo []string
	for _, p := range n.opts.Peers {
		if known[p] {
			continue
		}
		if gone[p] {
			if next, ok := n.seekNext[p]; ok && now.Before(next) {
				continue
			}
			n.seekNext[p] = now.Add(seekRemovedEvery)
		}
		todo = append(todo, p)
	}
	return todo
}

// seekRound asks every peer of todo in turn, in its own goroutine: the round
// ends when all are through, and a peer that fails is tried again with the
// next round.
func (n *Node) seekRound(ctx context.Context, todo []string) {
	go func() {
		defer n.seeking.Store(false)
		own := n.ownRecord()
		if own == nil {
			return
		}
		for _, addr := range todo {
			n.helloPeer(ctx, addr, own)
		}
	}()
}

// ownRecord is this node's own live member record, which proves its place
// to a configured peer: nil until the node has one.
func (n *Node) ownRecord() json.RawMessage {
	recs, raws, err := n.winners(contract.ClassMembers)
	if err != nil {
		return nil
	}
	for i, r := range recs {
		if r.ID == n.id && !r.Deleted {
			return raws[i]
		}
	}
	return nil
}

// helloPeer is one hello call to a configured peer by its address: the
// record goes out, the member list comes back and is taken record by record.
func (n *Node) helloPeer(ctx context.Context, addr string, own json.RawMessage) {
	// Any key may answer: what it answers is checked record by record.
	// The key is kept to weigh a 410.
	var mu sync.Mutex
	var answered ed25519.PublicKey
	c := meshClient(n.cert, func(k ed25519.PublicKey) bool {
		mu.Lock()
		answered = k
		mu.Unlock()
		return true
	}, 5*time.Second)
	var resp helloResponse
	err := postJSON(ctx, c, "https://"+addr+pathHello, helloRequest{Record: own}, &resp)
	c.CloseIdleConnections()
	if err != nil {
		mu.Lock()
		k := answered
		mu.Unlock()
		if n.removedBy(err, k) {
			n.noteRemoved()
		}
		n.log.Debug("cluster: configured peer not reached", "peer", addr, "err", err)
		return
	}
	if resp.Group != n.group {
		n.log.Warn("cluster: a configured peer is in another group (another cluster.secret_file?)", "peer", addr)
		return
	}
	if _, _, err := n.takeRecords(resp.Records, nil, false); err != nil {
		n.log.Warn("cluster: member list of a configured peer not taken", "peer", addr, "err", err)
	}
}

// removedBy is removedHere for an answer of a key this node did not choose
// (seek asks an address): it counts only when that key is an active member
// as this node sees it.
func (n *Node) removedBy(err error, key ed25519.PublicKey) bool {
	if len(key) == 0 || !n.removedHere(err) {
		return false
	}
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	_, ok := n.roster.ActiveKey(key)
	return ok
}

// seekRemovedEvery is how often seek asks the address of a removed member.
const seekRemovedEvery = time.Minute

// The status file: what a node writes for `schild cluster status`.

// statusFile is where a running node writes what it sees of its peers, for
// `schild cluster status`, which reads the directory and not the process.
// A file of its own and not rows of the store: the view is written every
// two seconds, and a commit to the store wakes every sync call that waits
// and makes the node look at its member records again. An idle node used
// to do that every two seconds for nothing but this heartbeat.
const statusFile = "status.json"

// statusView is the content of statusFile.
type statusView struct {
	// At is when the node wrote it, unix ms: the sign that it runs.
	At       int64                 `json:"at_ms"`
	Peers    map[string]statusPeer `json:"peers"`
	Counters map[string]uint64     `json:"counters"`
	// Clocks: how far the clock of a member is off this node's (NoteClock).
	Clocks map[string]statusClock `json:"clocks,omitempty"`
	// Blocks: how many blocks of the group run on this node (SetBlockCount);
	// nil: the node did not say.
	Blocks *int `json:"blocks,omitempty"`
}

type statusPeer struct {
	OutOK  int64  `json:"out_ok_ms"`
	InOK   int64  `json:"in_ok_ms"`
	Error  string `json:"error,omitempty"`
	Behind uint64 `json:"behind"`
}

type statusClock struct {
	SkewMS int64 `json:"skew_ms"`
	At     int64 `json:"at_ms"`
}

// SetBlockCount names the function that counts the blocks of the group that
// run on this node, for `schild cluster status`. The node holds the records
// of blocks and lifts; which of them run is known to what applies them.
func (n *Node) SetBlockCount(f func() int) {
	if f == nil {
		n.blockCount.Store(nil)
		return
	}
	n.blockCount.Store(&f)
}

// saveStatus writes what the node sees of its peers, for the status command.
func (n *Node) saveStatus() {
	v := statusView{At: n.now().UnixMilli(), Peers: map[string]statusPeer{}, Clocks: map[string]statusClock{},
		Counters: map[string]uint64{"applied": n.Applied.Load(), "rejected": n.Rejected.Load(), "deferred": n.Deferred.Load(), "unread": n.Unread.Load()}}
	n.pmu.Lock()
	ps := make([]*peer, 0, len(n.peers))
	for _, p := range n.peers {
		ps = append(ps, p)
	}
	for id, c := range n.clocks {
		v.Clocks[id] = c
	}
	n.pmu.Unlock()
	for _, p := range ps {
		p.mu.Lock()
		v.Peers[p.id] = statusPeer{OutOK: ms(p.outOK), InOK: ms(p.inOK), Error: p.err, Behind: p.behind}
		p.mu.Unlock()
	}
	if f := n.blockCount.Load(); f != nil {
		k := (*f)()
		v.Blocks = &k
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	// Written aside and moved into place: a reader never sees half a file.
	n.statusMu.Lock()
	defer n.statusMu.Unlock()
	path := filepath.Join(n.dir, statusFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// readStatusView reads statusFile of a cluster directory; ok false: none.
func readStatusView(dir string) (v statusView, ok bool) {
	raw, err := os.ReadFile(filepath.Join(dir, statusFile))
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &v) != nil {
		return statusView{}, false
	}
	return v, true
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

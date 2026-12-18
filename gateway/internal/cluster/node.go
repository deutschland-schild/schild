package cluster

import (
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// Options of a running node.
type Options struct {
	// Dir is <data>/cluster.
	Dir string
	// Listen is host:port of the mesh listener.
	Listen string
	Log    *slog.Logger
	Now    func() time.Time
	// Hold is how long a sync call waits for news (default 4 s).
	Hold time.Duration
	// Peers are cluster.peers: where a node set up by configuration finds
	// the group.
	Peers []string
}

// Node is this gateway in its group.
type Node struct {
	*state
	opts Options
	log  *slog.Logger

	// lookMu guards the look whether the store changed since the roster was
	// built (reload): the connection kept for it and the counter it read.
	lookMu   sync.Mutex
	lookConn *sql.Conn
	lookVer  int64
	lookSeen bool
	// vec: the vector as of the counter vecVer (vectorNow), under lookMu.
	vec        map[string]uint64
	vecVer     int64
	vecKept    bool
	rmu        sync.RWMutex
	roster     *contract.Roster
	rosterMark string

	hmu      sync.Mutex
	handlers map[string][]func(*contract.Record)
	// refused: per class, which records are not stored (Refuse).
	refused map[string]func(*contract.Record) bool
	tells   map[string]func(from string, body []byte)
	asks    map[string]func(from string, body []byte) ([]byte, error)

	// news wakes the sync calls that wait.
	nmu  sync.Mutex
	news chan struct{}

	pmu   sync.Mutex
	peers map[string]*peer
	// blockCount: how many blocks of the group run (SetBlockCount).
	blockCount atomic.Pointer[func() int]
	// statusMu: one writer of statusFile at a time.
	statusMu sync.Mutex
	// clocks: what the app noted of the members' clocks (NoteClock), under pmu.
	clocks map[string]statusClock

	cert tls.Certificate

	leases leases
	// takeMu: see take.
	takeMu sync.Mutex
	// wrapListener, in tests, stands between the mesh and its listener.
	wrapListener func(net.Listener) net.Listener
	// ln is the mesh listener Bind opened; Run serves it.
	lnMu sync.Mutex
	ln   net.Listener

	// Counters of schild cluster status.
	Applied, Rejected, Deferred, Unread atomic.Uint64
	// Compressed counts the answers this node sent compressed.
	Compressed atomic.Uint64

	addr    atomic.Pointer[string]
	seeking atomic.Bool
	// seekNext: when seek asks the address of a removed member again;
	// read and written by the one seek under way.
	seekNext map[string]time.Time
	// removed: a member answered that this node was removed.
	removed atomic.Bool
	synced  atomic.Bool
	// syncedByMember: the answer that made this node in step came from a
	// member that is in step itself (not from the start of a new group).
	syncedByMember atomic.Bool
	// lastInStep: when this node was last noted in step with its group,
	// unix ms (markInStepAt); 0: never.
	lastInStep atomic.Int64
	// stale: at its start the node had not been in step for longer than a
	// tombstone lives (EntryTombstoneKeep), see Open.
	stale atomic.Bool
	// storeGen moves when the store of the node changed (watchStore).
	storeGen atomic.Uint64
	// taking counts the takes under way (Taking).
	taking atomic.Int32
	// retake: a Resync is under way (resync.go).
	retake atomic.Int32
}

// Open loads the node of a data directory. ErrNoGroup: it belongs to none.
func Open(o Options) (*Node, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Hold <= 0 {
		o.Hold = 4 * time.Second
	}
	st, err := openState(o.Dir, false, o.Now)
	if err != nil {
		return nil, err
	}
	if st.group == "" {
		st.close()
		return nil, ErrNoGroup
	}
	// Class blocks of 0.1.0-alpha.6 is gone (contracts/cluster.md section
	// 16): the records a build before kept of it leave, and with them the
	// client addresses of its blocks.
	if res, err := st.db.Exec(`DELETE FROM records WHERE class = ?`, contract.RetiredClassBlocks); err != nil {
		st.close()
		return nil, err
	} else if c, _ := res.RowsAffected(); c > 0 {
		o.Log.Info("cluster: records of class blocks of 0.1.0-alpha.6 deleted; this version shares blocks by incident", "records", c)
	}
	n := &Node{state: st, opts: o, log: o.Log, handlers: map[string][]func(*contract.Record){}, news: make(chan struct{}), peers: map[string]*peer{},
		seekNext: map[string]time.Time{}}
	if n.cert, err = selfCert(st.key); err != nil {
		st.close()
		return nil, err
	}
	if err := n.reload(); err != nil {
		st.close()
		return nil, err
	}
	n.opts.Peers = canonicalPeers(o.Peers)
	// A node removed before its stop stays removed: it serves with the
	// state it has and shares nothing, from its start on.
	if v, err := st.meta("removed"); err == nil && len(v) > 0 {
		n.removed.Store(true)
	}
	n.rmu.RLock()
	if n.roster.Removed(n.id) {
		n.removed.Store(true)
	}
	n.rmu.RUnlock()
	if at, err := strconv.ParseInt(n.Mark(markInStepAt), 10, 64); err == nil && at > 0 {
		n.lastInStep.Store(at)
		if away := st.now().Sub(time.UnixMilli(at)); away > EntryTombstoneKeep {
			if err := st.forgetShared(); err != nil {
				st.close()
				return nil, err
			}
			n.stale.Store(true)
			n.log.Warn("cluster: this node was not in step with its group for longer than a removed entry is remembered; it takes the state of its group anew from a member that is in step and hands over none of the settings, access and login entries and none of the routes it held",
				"away", away.Round(time.Hour).String(), "keep", EntryTombstoneKeep.String())
		}
	}
	return n, nil
}

// On registers f for records of a class that became the state here and
// were written by another node. It runs in the goroutine of the sync, one
// record at a time.
func (n *Node) On(class string, f func(*contract.Record)) {
	// Copy on write: a take running at the same time holds the old map and
	// reads it without the lock.
	n.hmu.Lock()
	hs := make(map[string][]func(*contract.Record), len(n.handlers)+1)
	for c, fs := range n.handlers {
		hs[c] = fs
	}
	hs[class] = append(append([]func(*contract.Record){}, n.handlers[class]...), f)
	n.handlers = hs
	n.hmu.Unlock()
}

// Refuse registers f for the records of a class: a record that passed every
// check and that f reports is not stored and not applied. The vector moves
// past it as past a record that lost against the one held, so no member is
// asked for it again; a record of another class (a lift, an erasure) is why
// it must not come back, and the node holds that one and hands it on. f runs
// with the write lock of the store held: it may read the store and must not
// write to it or wait for a lock that a writer holds.
func (n *Node) Refuse(class string, f func(*contract.Record) bool) {
	n.hmu.Lock()
	rs := make(map[string]func(*contract.Record) bool, len(n.refused)+1)
	for c, r := range n.refused {
		rs[c] = r
	}
	rs[class] = f
	n.refused = rs
	n.hmu.Unlock()
}

// Drop removes the record that is the state of one thing from the store,
// before its time: the block a lift ended (contracts/cluster.md, lifts).
// The vector stays, so the record is not asked for again; that it is not
// stored when a member hands it over later is the word of Refuse.
func (n *Node) Drop(class, id string) error {
	n.wmu.Lock()
	defer n.wmu.Unlock()
	res, err := n.db.Exec(`DELETE FROM records WHERE class = ? AND id = ? AND state = ?`, class, id, stateWinner)
	if err != nil {
		return err
	}
	if c, _ := res.RowsAffected(); c > 0 {
		n.storeGen.Add(1)
	}
	return nil
}

// Publish writes a record of this node and hands it to the peers.
func (n *Node) Publish(class, id string, data any, deleted bool, expires time.Time) (*contract.Record, error) {
	rec, err := n.publish(class, id, data, deleted, expires)
	if err != nil {
		return nil, err
	}
	if class == contract.ClassMembers {
		_ = n.reload()
	}
	n.wake()
	return rec, nil
}

// PublishNew is Publish for a thing the group holds no record of: it writes
// the record only when this node's store holds none that is the state of
// (class, id), a tombstone included, and returns ErrHeld otherwise. The
// look and the write are one step, so a record another node wrote of the
// thing is never replaced by it: the handover of something a node held
// before it had a group (the routes of the gateway). It returns ErrCancelled
// while this node holds a note that it does not hand the thing over
// (CancelNew).
func (n *Node) PublishNew(class, id string, data any) (*contract.Record, error) {
	rec, err := n.publishIf(class, id, data, false, time.Time{}, 0, true)
	if err != nil {
		return nil, err
	}
	n.wake()
	return rec, nil
}

// CancelNew notes, in the store, that this node does not hand over a thing
// it held before it had a group: the thing was removed on this node before
// its record was written. note says what was cancelled. The note is written
// only when the store holds no record that is the state of (class, id), a
// tombstone included; otherwise CancelNew returns ErrHeld and the caller has
// to look at that record. The look and the write are one step. While the
// note is there, PublishNew writes no record of the thing (ErrCancelled).
// The note stays on this node and is no record: a thing of another node
// with the same id is left alone.
func (n *Node) CancelNew(class, id string, note []byte) error {
	return n.cancelNew(class, id, note)
}

// CancelledNew returns the notes of CancelNew of a class, by id.
func (n *Node) CancelledNew(class string) (map[string][]byte, error) {
	return n.cancelledNew(class)
}

// ForgetCancelled removes the note of CancelNew of one thing.
func (n *Node) ForgetCancelled(class, id string) error {
	return n.forgetCancelled(class, id)
}

// CanWrite reports whether the store takes a write now: it begins a write
// and takes it back. A caller that has to do something it cannot undo
// before it writes a record (the gateway loads a route into Caddy) asks
// first. No promise: the write itself can still fail.
func (n *Node) CanWrite() error {
	n.wmu.Lock()
	defer n.wmu.Unlock()
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE meta SET v = v WHERE k = 'hlc'`)
	return err
}

// PublishRemoval writes a tombstone without data whose expires is keep
// after the wall part of its own clock, in whole seconds. The clock of a
// record is taken in the transaction that stores it and may be ahead of
// the wall clock of this node. A class whose readers measure expires
// against the clock of the record (the removal of a route,
// contracts/cluster.md section 4a) gets a record that keeps its bounds
// whatever the two clocks of this node say.
func (n *Node) PublishRemoval(class, id string, keep time.Duration) (*contract.Record, error) {
	rec, err := n.publishIf(class, id, nil, true, time.Time{}, keep, false)
	if err != nil {
		return nil, err
	}
	n.wake()
	return rec, nil
}

// Get returns the record that is the state of one thing; nil: none.
func (n *Node) Get(class, id string) (*contract.Record, error) {
	var raw []byte
	err := n.db.QueryRow(`SELECT raw FROM records WHERE class = ? AND id = ? AND state = ?`, class, id, stateWinner).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r contract.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Mark and SetMark keep a note per thing next to the records: what of the
// local value this node last brought in step with the group.
func (n *Node) Mark(key string) string {
	v, _ := n.meta("mark:" + key)
	return string(v)
}

func (n *Node) SetMark(key, value string) error {
	n.wmu.Lock()
	defer n.wmu.Unlock()
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	if err := setMeta(tx, "mark:"+key, []byte(value)); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Keep stores what a value of the group replaced on this node, so that
// nothing a node held before it joined is gone without a copy.
func (n *Node) Keep(key string, value []byte) error {
	n.wmu.Lock()
	defer n.wmu.Unlock()
	_, err := n.db.Exec(`INSERT INTO replaced(k, at_ms, v) VALUES(?, ?, ?)`, key, n.now().UnixMilli(), value)
	return err
}

// Alone reports whether this node is the only gateway of its group and
// names no peer to find: there is nobody it could be in step with.
func (n *Node) Alone() bool {
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	own := ""
	for _, e := range n.roster.Members() {
		if !e.Removed && e.ID != n.id && e.Member.Role == contract.RoleGateway {
			return false
		}
		if e.ID == n.id {
			own = e.Member.Address
		}
	}
	for _, p := range n.opts.Peers {
		if p != own {
			return false
		}
	}
	return true
}

// Synced reports whether this node took everything a member had to give
// since its start, or is the only gateway of its group. Before that it
// does not know what the group holds.
func (n *Node) Synced() bool {
	if n.synced.Load() {
		return true
	}
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	own := ""
	for _, e := range n.roster.Members() {
		if !e.Removed && e.ID != n.id && e.Member.Role == contract.RoleGateway {
			return false
		}
		if e.ID == n.id {
			own = e.Member.Address
		}
	}
	// A node set up by configuration that knows no member yet is not alone:
	// its peers are named, it has only not reached one. Until it does, it
	// does not know what the group holds.
	for _, p := range n.opts.Peers {
		if p != own {
			return false
		}
	}
	return true
}

// State returns the records that are the state of a class.
func (n *Node) State(class string) ([]*contract.Record, error) {
	recs, _, err := n.winners(class)
	return recs, err
}

func (n *Node) wake() {
	n.storeGen.Add(1) // what woke the calls changed the store
	n.nmu.Lock()
	close(n.news)
	n.news = make(chan struct{})
	n.nmu.Unlock()
}

func (n *Node) waitNews() <-chan struct{} {
	n.nmu.Lock()
	defer n.nmu.Unlock()
	return n.news
}

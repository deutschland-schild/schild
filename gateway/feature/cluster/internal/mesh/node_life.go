package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

const EntryTombstoneKeep = contract.EntryTombstoneKeep

// markInStepAt is the note of when the node was last in step with its group
// (unix ms). A mark, so a move to a new group carries it.
const markInStepAt = "in_step_at"

// inStepNoteEvery is how often a node that is in step notes it again.
const inStepNoteEvery = 10 * time.Minute

// sharedClasses are the classes whose removed entries end with their
// tombstone (EntryTombstoneKeep). The routes are one of them: a node that
// was away for longer may hold the record of a route whose removal the
// group has forgotten, and no member would ever take that record back.
var sharedClasses = []string{contract.ClassSettings, contract.ClassAccess, contract.ClassLogins, contract.ClassRoutes}

// Bind opens the mesh listener, so a port that is taken stops the start of
// the gateway instead of the mesh later. Run binds it itself when Bind was
// not called.
func (n *Node) Bind() error {
	n.lnMu.Lock()
	defer n.lnMu.Unlock()
	if n.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", n.opts.Listen)
	if err != nil {
		return fmt.Errorf("cluster.listen %s: %w", n.opts.Listen, err)
	}
	n.ln = ln
	return nil
}

// takeListener hands the listener Bind opened to Run, once.
func (n *Node) takeListener() net.Listener {
	n.lnMu.Lock()
	defer n.lnMu.Unlock()
	ln := n.ln
	n.ln = nil
	return ln
}

// Close ends the node's database, and the listener of a node that Bind
// opened and that never ran. Run has to have returned.
func (n *Node) Close() {
	if ln := n.takeListener(); ln != nil {
		_ = ln.Close()
	}
	n.state.close()
}

// ID, Group and Name of this node.
func (n *Node) ID() string    { return n.id }
func (n *Node) Group() string { return n.group }
func (n *Node) Name() string {
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	if m, ok := n.roster.Member(n.id); ok {
		return m.Name
	}
	return n.id
}

// Removed reports whether a member told this node that it was removed from
// the group. It then serves with the state it has and shares nothing.
func (n *Node) Removed() bool { return n.removed.Load() }

// Addr is the address the mesh listener bound; empty before Run.
func (n *Node) Addr() string {
	if p := n.addr.Load(); p != nil {
		return *p
	}
	return ""
}

// forgetShared drops what a node that was away too long holds of the
// shared classes, what it noted of having brought its values in step (the
// marks "entries:" of the gateway) and the gateway's mark "in_step": the
// records come again from a member, from the first on (runPeer), and are
// the group's state.
func (s *state) forgetShared() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range sharedClasses {
		if _, err := tx.Exec(`DELETE FROM records WHERE class = ?`, c); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM meta WHERE k LIKE 'mark:entries:%'`); err != nil {
		return err
	}
	// The gateway's note that the node was in step once goes too: until a
	// member that is in step brings it in step again, it is a fresh node
	// and does not serve alone with what it held (the gateway's inService).
	if _, err := tx.Exec(`DELETE FROM meta WHERE k = 'mark:in_step'`); err != nil {
		return err
	}
	return tx.Commit()
}

// Stale reports whether this node had not been in step with its group for
// longer than EntryTombstoneKeep when it started.
func (n *Node) Stale() bool { return n.stale.Load() }

// TakesGroupState reports whether this node has to take the state of its
// group as it is and hand over nothing it held from before: it was away
// too long (Stale), and it came in step from a member that is in step. A
// node that came in step with the start of a new group (every member as
// fresh or away as itself) has nobody to take from and hands over what it
// holds.
func (n *Node) TakesGroupState() bool {
	return n.stale.Load() && n.synced.Load() && n.syncedByMember.Load()
}

// canonicalPeers writes every address of cluster.peers the way a member
// record carries it (netip.AddrPort.String), so the two compare.
func canonicalPeers(peers []string) []string {
	out := make([]string, 0, len(peers))
	for _, p := range peers {
		if ap, err := netip.ParseAddrPort(p); err == nil {
			p = ap.String()
		}
		out = append(out, p)
	}
	return out
}

// Registered lists the handlers registered (On, OnTell, OnAsk) as
// "on:<class>", "tell:<kind>" and "ask:<kind>", sorted.
func (n *Node) Registered() []string {
	n.hmu.Lock()
	defer n.hmu.Unlock()
	var out []string
	for c := range n.handlers {
		out = append(out, "on:"+c)
	}
	for k := range n.tells {
		out = append(out, "tell:"+k)
	}
	for k := range n.asks {
		out = append(out, "ask:"+k)
	}
	sort.Strings(out)
	return out
}

// inStepAnswer is what this node answers a sync call with as in_step: it
// is in step now, or was within EntryTombstoneKeep (a node of a group that
// restarts as a whole holds the group's state before any of them synced).
func (n *Node) inStepAnswer() bool {
	if n.Synced() {
		return true
	}
	at := n.lastInStep.Load()
	return !n.stale.Load() && at > 0 && n.now().Sub(time.UnixMilli(at)) < EntryTombstoneKeep
}

// markSynced makes the node in step; byMember: the answer came from a
// member that is in step itself.
func (n *Node) markSynced(byMember bool) {
	if n.synced.Load() {
		return
	}
	if byMember {
		n.syncedByMember.Store(true)
	}
	if n.synced.CompareAndSwap(false, true) {
		n.noteInStep()
	}
}

// noteInStep keeps in the store when the node was in step (markInStepAt).
func (n *Node) noteInStep() {
	now := n.now().UnixMilli()
	if err := n.SetMark(markInStepAt, strconv.FormatInt(now, 10)); err != nil {
		n.log.Warn("cluster: the time this node was in step is not noted", "err", err)
		return
	}
	n.lastInStep.Store(now)
}

// newGroup reports whether every member this node knows has answered it in
// this run as a node that is not in step (and was not within
// EntryTombstoneKeep), and every address of cluster.peers is a member it
// knows: the group is new as a whole, nobody holds anything of it to wait
// for, and the nodes count each other's answers.
func (n *Node) newGroup() bool {
	n.rmu.RLock()
	members := n.roster.Members()
	n.rmu.RUnlock()
	addrs := map[string]bool{}
	var others []string
	for _, e := range members {
		if e.Removed || e.Member.Role != contract.RoleGateway {
			continue
		}
		addrs[e.Member.Address] = true
		if e.ID != n.id {
			others = append(others, e.ID)
		}
	}
	for _, p := range n.opts.Peers {
		if !addrs[p] {
			return false
		}
	}
	if len(others) == 0 {
		return false
	}
	n.pmu.Lock()
	defer n.pmu.Unlock()
	for _, id := range others {
		p := n.peers[id]
		if p == nil {
			return false
		}
		p.mu.Lock()
		fresh := p.fresh
		p.mu.Unlock()
		if !fresh {
			return false
		}
	}
	return true
}

// selfCert is the certificate the node shows in the mesh: self-signed with
// its key. Nobody reads its names or dates; a member is known by the key.
func selfCert(key ed25519.PrivateKey) (tls.Certificate, error) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "schild-cluster"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// peerKey is the Ed25519 key of the certificate a TLS peer showed.
func peerKey(cs *tls.ConnectionState) (ed25519.PublicKey, bool) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil, false
	}
	k, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return k, ok
}

// watchEvery is how often a node looks whether a command on the host wrote
// into its store.
const watchEvery = 500 * time.Millisecond

// watchStore wakes the sync calls that wait for news when something wrote
// into the store that did not wake them itself: a command on the host
// (schild cluster remove) writes into the same file. One look for
// the whole node, where every waiting call used to look for itself: with
// fifteen members waiting that was thirty queries a second on an idle node.
//
// SQLite counts the commits of other connections per connection (PRAGMA
// data_version), so the look keeps one connection of its own. Should that
// fail, the node falls back to waking the calls on every look, which is
// what they did before.
func (n *Node) watchStore(ctx context.Context) {
	conn, err := n.db.Conn(ctx)
	if err == nil {
		defer conn.Close()
	}
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	var last int64 = -1
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if conn == nil {
			n.storeGen.Add(1)
			n.wake()
			continue
		}
		var v int64
		if err := conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&v); err != nil {
			n.storeGen.Add(1)
			n.wake()
			continue
		}
		if v != last {
			n.storeGen.Add(1)
			if last != -1 {
				n.wake()
			}
			last = v
		}
	}
}

// StoreGen is a number that moves whenever something was written into the
// node's store, by the node or by a command on the host, seen within
// watchEvery. Equal numbers at two moments mean the records the node holds
// are the same; a caller that computed something from them may keep it.
func (n *Node) StoreGen() uint64 { return n.storeGen.Load() }

// Run serves the mesh and keeps in step with every member until ctx ends.
func (n *Node) Run(ctx context.Context) error {
	srv, ln, err := n.listen()
	if err != nil {
		return err
	}
	a := ln.Addr().String()
	n.addr.Store(&a)
	n.log.Info("cluster: mesh listening", "listen", a, "group", n.group, "node", n.id)
	// Before the mesh answers: nothing else takes a record meanwhile.
	if err := n.readUnread(); err != nil {
		n.log.Warn("cluster: the records kept unread were not looked at again", "err", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	go n.watchStore(ctx)
	n.seek(ctx)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var sweep int
	var noted time.Time
	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(sctx)
			cancel()
			_ = srv.Close()
			n.stopPeers()
			return nil
		case err := <-done:
			n.stopPeers()
			return err
		case <-tick.C:
			noted = n.tick(ctx, &sweep, noted)
		}
	}
}

// tick is one second of Run: the roster is read, the peers are kept in
// touch, the status file and the expiry run now and then, and a node that
// is in step with its group notes it. noted is when it last did.
func (n *Node) tick(ctx context.Context, sweep *int, noted time.Time) time.Time {
	if err := n.reload(); err != nil {
		n.log.Warn("cluster: member list not read", "err", err)
	}
	n.seek(ctx)
	n.syncPeers(ctx)
	// Every fifth second: `schild cluster status` takes a node for
	// running while its view is younger than ten.
	if *sweep++; *sweep%5 == 0 {
		n.saveStatus()
	}
	if *sweep%60 == 0 {
		if _, err := n.expire(n.now()); err != nil {
			n.log.Warn("cluster: expired records not dropped", "err", err)
		}
	}
	// In step and in touch with its group (or its only gateway): noted now
	// and then, so a node knows at its next start how long it was away
	// (Open).
	if n.now().Sub(noted) >= inStepNoteEvery && !n.Removed() && n.Synced() && (n.Alone() || len(n.Reachable()) > 0) {
		noted = n.now()
		n.noteInStep()
	}
	return noted
}

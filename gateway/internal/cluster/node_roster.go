package cluster

import (
	"context"
	"crypto/ed25519"
	"net/http"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// IsMember reports whether id is an active member as this node sees it.
func (n *Node) IsMember(id string) bool {
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	_, ok := n.roster.Member(id)
	return ok
}

func (n *Node) activeKey(pub ed25519.PublicKey, roles ...string) (string, bool) {
	if err := n.reload(); err != nil {
		return "", false
	}
	n.rmu.RLock()
	defer n.rmu.RUnlock()
	return n.roster.ActiveKey(pub, roles...)
}

// refuse answers a caller that is no member: 410 when it was one and was
// removed, so that node can say so in its log, else 403.
func (n *Node) refuse(w http.ResponseWriter, pub ed25519.PublicKey) {
	n.rmu.RLock()
	removed := n.roster.Removed(contract.NodeID(pub))
	n.rmu.RUnlock()
	if removed {
		w.Header().Set(headerGroup, n.group)
		http.Error(w, "removed from the group", http.StatusGone)
		return
	}
	http.Error(w, "no member", http.StatusForbidden)
}

// reload builds the roster from the member records held, when they changed.
// A command on the host writes them into the same file (schild cluster
// remove), so the node looks before every decision that rests on the
// roster: a removed member must not pass for the second until a timer.
//
// The look is the change counter of the file (PRAGMA data_version on a
// connection kept for it): it moves with every commit of any other
// connection, of this process or of a command on the host, at the moment of
// the commit. While it stands, nothing was written and the roster holds;
// the member records are read only when it moved. A node used to query
// them on every incoming call.
func (n *Node) reload() error {
	n.lookMu.Lock()
	defer n.lookMu.Unlock()
	ver, looked := n.lookVersion()
	if looked && n.lookSeen && ver == n.lookVer {
		n.rmu.RLock()
		holds := n.roster != nil && n.rosterMark != ""
		n.rmu.RUnlock()
		if holds {
			return nil
		}
	}
	var mark string
	if err := n.db.QueryRow(`SELECT count(*) || ':' || coalesce(max(hlc), 0) || ':' || coalesce(sum(deleted), 0) FROM records WHERE class = ? AND state = ?`,
		contract.ClassMembers, stateWinner).Scan(&mark); err != nil {
		return err
	}
	// The counter as read before the records: a commit in between moves it
	// again and the next look reads the records once more.
	n.lookVer, n.lookSeen = ver, looked
	n.rmu.RLock()
	same := n.roster != nil && mark == n.rosterMark
	n.rmu.RUnlock()
	if same {
		return nil
	}
	ro, err := n.state.roster()
	if err != nil {
		return err
	}
	n.rmu.Lock()
	n.roster, n.rosterMark = ro, mark
	n.rmu.Unlock()
	return nil
}

// vectorNow is the vector of this node. It is read from the store when the
// store changed since the last reading and kept otherwise: every sync call
// a member makes, and every answer the node takes, needs it, and on an idle
// node that was a query each for a vector that had not moved.
func (n *Node) vectorNow() (map[string]uint64, error) {
	n.lookMu.Lock()
	defer n.lookMu.Unlock()
	ver, looked := n.lookVersion()
	if !looked || !n.vecKept || n.vecVer != ver {
		v, err := n.state.vector()
		if err != nil {
			return nil, err
		}
		// Kept under the counter read before the vector: a commit in
		// between moves it and the next call reads again.
		n.vec, n.vecVer, n.vecKept = v, ver, looked
	}
	out := make(map[string]uint64, len(n.vec))
	for o, seq := range n.vec {
		out[o] = seq
	}
	return out, nil
}

// lookVersion reads the change counter of the store on the connection kept
// for it. ok false: it could not be read, and the caller reads the records.
// Called with lookMu held.
func (n *Node) lookVersion() (ver int64, ok bool) {
	if n.lookConn == nil {
		c, err := n.db.Conn(context.Background())
		if err != nil {
			return 0, false
		}
		n.lookConn, n.lookSeen = c, false
	}
	if err := n.lookConn.QueryRowContext(context.Background(), "PRAGMA data_version").Scan(&ver); err != nil {
		_ = n.lookConn.Close()
		n.lookConn = nil
		return 0, false
	}
	return ver, true
}

// heldAnywhere reports whether the last answer of any member put records
// off (a clock ahead, an origin not known yet).
func (n *Node) heldAnywhere() bool {
	n.pmu.Lock()
	defer n.pmu.Unlock()
	for _, p := range n.peers {
		p.mu.Lock()
		held := p.held
		p.mu.Unlock()
		if held {
			return true
		}
	}
	return false
}

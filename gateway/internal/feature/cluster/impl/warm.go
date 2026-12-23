package impl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// A node that starts takes the running counts of its group before it serves
// (behaviour_engine/warm.go, ADR-0010): the per-second counts tell it only what
// the others count from now on, and without what they hold already a client
// one failed login short of a block would start anew on it.
//
// The node asks one member it reaches for the state, page by page, and adds
// it to its own counters; a few seconds later it asks once more and only
// raises what is below, which brings what was counted while the others did
// not tell it yet. Readiness waits for the first pass (InService). It must
// not wait for ever: after warmTries failed tries with a member in reach the
// node serves with what it has, says so in its log and shows the reason
// cluster_counts_not_taken on the overview until a pass succeeds.

const (
	askWarm = "counts_state"
	// warmDeadline bounds one pass over all pages: on one network the state
	// of a full node (some ten megabytes) passes in well under a second;
	// what takes longer is a member in trouble, and the node asks the next.
	warmDeadline = 5 * time.Second
	// warmTries: tries before the node serves without the state.
	warmTries = 3
	// warmAgain is when the second pass follows the first: by then every
	// member that reaches the node tells it its counts.
	warmAgain = 3 * time.Second
	// warmMaxPages bounds the pages of one pass, whatever a member says:
	// more than the steps of the cursor there are not.
	warmMaxPages = 256
	// warmAnswer bounds one page on the wire, below what an Ask may answer.
	warmAnswer = 6 << 20
	// warmMaxBytes bounds the total serialized bytes buffered across all pages
	// of one pass before applying them atomically.
	warmMaxBytes = 64 << 20
)

// warmWaitNS is how long the node waits for a member to ask before it calls
// the handover done with nobody to ask.
var warmWaitNS atomic.Int64

// warmRetryNS is how long a node waits between later passes when the initial
// handover failed (cluster_counts_not_taken). Tests may shorten it.
var warmRetryNS atomic.Int64

func warmWait() time.Duration {
	if ns := warmWaitNS.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 5 * time.Second
}

func warmRetry() time.Duration {
	if ns := warmRetryNS.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 30 * time.Second
}

type warmQuestion struct {
	Cursor int `json:"cursor"`
}

type warmAnswerPage struct {
	// Next is the cursor of the page after this one; below zero: the last.
	Next  int             `json:"next"`
	State json.RawMessage `json:"state"`
}

// errWarmUnknown: the member runs a build that does not know the question.
var errWarmUnknown = errors.New("the member does not know the question")

// startWarm answers the question for the running state and takes the state
// of the group once at the start.
func (s *ClusterState) startWarm(ctx context.Context) {
	s.node.OnAsk(askWarm, func(_ string, body []byte) ([]byte, error) {
		var q warmQuestion
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		page, next, err := s.connected.Load().counts.AllCounts(q.Cursor) // startCounts found it
		if err != nil {
			return nil, err
		}
		out, err := json.Marshal(warmAnswerPage{Next: next, State: page})
		if err == nil && len(out) > warmAnswer {
			err = errors.New("cluster: a page of the running state is too large")
		}
		return out, err
	})
	s.loop("cluster-warm", func(ctx context.Context) {
		s.warmStart(ctx)
		<-ctx.Done() // done once per start
	})
}

// warmPause waits d or, if that is later, until ctx is done; false says the
// wait was cut short.
func warmPause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// warmReady waits for the moment a member can be asked; false says there is
// nobody to ask and readiness has its own rule for it.
//
// Whom to ask is known when the node is in step. A node that reaches
// nobody has nobody to ask: readiness has its own rule for it.
func (s *ClusterState) warmReady(ctx context.Context) bool {
	node := s.node
	waited := time.Duration(0)
	for !node.Synced() || len(node.Reachable()) == 0 {
		if node.Removed() || node.Alone() || (node.Synced() && waited >= warmWait()) {
			s.warmDone.Store(true)
			return false
		}
		if !warmPause(ctx, 50*time.Millisecond) {
			return false
		}
		if node.Synced() {
			waited += 50 * time.Millisecond
		}
	}
	return true
}

// warmStart is the handover at the start of a node.
func (s *ClusterState) warmStart(ctx context.Context) {
	if s.warmDone.Load() {
		return
	}
	if !s.warmReady(ctx) {
		return
	}
	if s.warmTake(ctx) {
		return
	}
	node := s.node
	// Not for ever out of traffic: the node serves and counts from here.
	s.warmFailed.Store(true)
	s.warmDone.Store(true)
	s.core.Log.Error("cluster: this node serves without the running counts of its group; limits and scenarios count on it from zero for the length of their windows")

	// Retry in the background with raise=true so cluster_counts_not_taken
	// ends once a later pass succeeds without double-counting recent traffic.
	retry, unknown := 0, 0
	for s.warmFailed.Load() && !node.Removed() {
		if !warmPause(ctx, warmRetry()) {
			return
		}
		peers := node.Reachable()
		if len(peers) == 0 {
			continue
		}
		peer := peers[(retry+unknown)%len(peers)]
		err := s.takeWarm(ctx, peer, true)
		if err == nil {
			s.core.Log.Info("cluster: took the running counts of the group on a later pass", "from", node.PeerName(peer))
			return
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errWarmUnknown) {
			if unknown++; unknown >= len(peers) {
				s.warmFailed.Store(false)
				s.core.Log.Info("cluster: no member this node reaches hands over running counts (an older build); the node counts on with what it has")
				return
			}
			continue
		}
		unknown = 0
		retry++
		ratelog.Warn(s.core.Log, "cluster: the running counts of the group were not taken on a later pass either; the node tries again", "from", node.PeerName(peer), "err", err)
	}
}

// warmTake asks the members until a pass takes the counts, on a later try
// and on another member after a member that does not know the question.
// False says no pass succeeded: the node serves and counts from zero.
func (s *ClusterState) warmTake(ctx context.Context) bool {
	node := s.node
	tries, unknown := 0, 0
	for tries < warmTries {
		peers := node.Reachable()
		if len(peers) == 0 {
			return false
		}
		peer := peers[(tries+unknown)%len(peers)]
		err := s.takeWarm(ctx, peer, false)
		if err == nil {
			s.warmDone.Store(true)
			s.core.Log.Info("cluster: took the running counts of the group", "from", node.PeerName(peer))
			if warmPause(ctx, warmAgain) {
				if err := s.takeWarm(ctx, peer, true); err != nil {
					s.core.Log.Warn("cluster: the second look at the running counts of the group failed; the node counts on with what it took", "from", node.PeerName(peer), "err", err)
				}
			}
			return true
		}
		if ctx.Err() != nil {
			return true
		}
		if errors.Is(err, errWarmUnknown) {
			// A member of an older build during an update: ask the others,
			// and when none knows the question there is nothing to take.
			if unknown++; unknown >= len(peers) {
				s.warmDone.Store(true)
				s.core.Log.Info("cluster: no member this node reaches hands over running counts (an older build); the node starts counting at zero")
				return true
			}
			continue
		}
		tries++
		s.core.Log.Warn("cluster: the running counts of the group were not taken", "from", node.PeerName(peer), "try", tries, "err", err)
		if !warmPause(ctx, 250*time.Millisecond) {
			return true
		}
	}
	return false
}

// takeWarm asks one member for its running state and takes every page.
// Pages are buffered until the pass finishes so an aborted pass never leaves
// partial counts that a retry from cursor 0 would add a second time.
// raise: only bring up what is below (the second pass or a later retry).
func (s *ClusterState) takeWarm(ctx context.Context, peer string, raise bool) error {
	ctx, cancel := context.WithTimeout(ctx, warmDeadline)
	defer cancel()
	skip := func(k netip.Prefix) bool {
		// An address erased in the group must not come back with the state
		// of a member that had not erased yet.
		at, erased := s.erased.at(k.Addr())
		return erased && k.Bits() == k.Addr().BitLen() && time.Since(at) < 10*time.Minute
	}
	var states [][]byte
	totalBytes := 0
	for cursor, pages := 0, 0; cursor >= 0; pages++ {
		if pages >= warmMaxPages {
			return errors.New("the pages do not end")
		}
		q, _ := json.Marshal(warmQuestion{Cursor: cursor})
		raw, err := s.node.Ask(ctx, peer, askWarm, q)
		if err != nil {
			if se := (*mesh.StatusError)(nil); errors.As(err, &se) && se.Code == http.StatusNotFound {
				return errWarmUnknown
			}
			return err
		}
		totalBytes += len(raw)
		if totalBytes > warmMaxBytes {
			return errors.New("the running state is too large")
		}
		var ans warmAnswerPage
		if err := json.Unmarshal(raw, &ans); err != nil {
			return err
		}
		if ans.Next >= 0 && ans.Next <= cursor {
			return errors.New("the cursor does not move on")
		}
		if ans.State != nil {
			states = append(states, ans.State)
		}
		cursor = ans.Next
	}
	if err := s.connected.Load().counts.TakeAllCounts(states, raise, skip); err != nil {
		return err
	}
	s.warmFailed.Store(false)
	return nil
}

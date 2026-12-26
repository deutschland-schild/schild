package internal

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/firewall"
)

// firewallHandoff is the handoff of the blocks to the host's firewall (FEAT-10).
type firewallHandoff struct {
	// Blocks returns every block that runs now, as the firewall gets it.
	Blocks func() []firewall.Block
	// poll is how often a waiting call looks for a change (default 1 s).
	poll time.Duration
	// Wait bounds a call (default firewall.Wait).
	Wait time.Duration

	*firewallReports
}

// firewallReports is what `schild firewall run` was given and what it said.
type firewallReports struct {
	mu   sync.Mutex
	last firewall.Report
	// sent remembers the clients of the last answers by revision, so that a
	// report of what was applied names the clients the table holds.
	sent  map[string]map[string]bool
	order []string
}

// maxRevisions the gateway remembers for reports.
const maxRevisions = 8

func (s *AgentAPIService) FirewallState() (last firewall.Report, ok bool) {
	f := &s.AgentAPIState.firewall
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last, !f.last.At.IsZero()
}

// firewallBlocks are the blocks that run, for `schild firewall run` (FEAT-10):
// every client key with its end, sorted by client. Keys that share an address
// with the allowlist, a trusted proxy or this host are left out: the firewall
// drops before schild is asked, so there the allowlist could not win (FEAT-13).
// Above firewall.MaxBlocks the ones ending last are left out (they still run
// in schild); among blocks with the same end the client decides, so the cut
// and with it the revision are the same at every call.
func (s *AgentAPIService) firewallBlocks() []firewall.Block {
	if s.Blocks.blocks == nil {
		return nil
	}
	run := s.Blocks.blocks.Running()
	own := s.ownAddresses()
	out := make([]firewall.Block, 0, len(run))
	for _, b := range run {
		if own(b.Key) {
			continue
		}
		out = append(out, firewall.Block{Client: firewall.ClientOf(b.Key), Until: b.Until.UTC().Truncate(time.Second), Incident: b.Incident})
	}
	byClient := func(x, y firewall.Block) int { return strings.Compare(x.Client, y.Client) }
	if len(out) > firewall.MaxBlocks {
		slices.SortFunc(out, func(x, y firewall.Block) int {
			if c := x.Until.Compare(y.Until); c != 0 {
				return c
			}
			return byClient(x, y)
		})
		out = out[:firewall.MaxBlocks]
	}
	slices.SortFunc(out, byClient)
	return out
}

// ownAddresses returns the test for clients nobody may block: true when the key, an IPv4
// address or an IPv6 /64, shares an address with the allowlist, a trusted proxy or this host.
// Ask one test for many keys (hot_path.HotPath.GatewayAddresses).
func (s *AgentAPIService) ownAddresses() func(client netip.Prefix) bool {
	now, ofGateway := time.Now(), s.hotPath.GatewayAddresses()
	return func(client netip.Prefix) bool { return s.allowlist.Overlaps(client, now) || ofGateway(client) }
}

func (d *firewallHandoff) remember(rev string, blocks []firewall.Block) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sent == nil {
		d.sent = map[string]map[string]bool{}
	}
	if _, ok := d.sent[rev]; ok {
		return
	}
	set := make(map[string]bool, len(blocks))
	for _, b := range blocks {
		set[b.Client] = true
	}
	d.sent[rev] = set
	d.order = append(d.order, rev)
	if len(d.order) > maxRevisions {
		delete(d.sent, d.order[0])
		d.order = d.order[1:]
	}
}

func (d *firewallHandoff) record(req firewall.SyncRequest, at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	clients, ok := d.sent[req.Applied]
	d.last = firewall.Report{At: at, Applied: req.Applied, Held: req.Held, Table: req.Table, Version: req.Version, Error: req.Error, Clients: clients, Complete: ok}
}

func (d *firewallHandoff) answer() firewall.SyncResponse {
	blocks := d.Blocks()
	if blocks == nil {
		blocks = []firewall.Block{}
	}
	return firewall.SyncResponse{Revision: firewall.Revision(blocks), Blocks: blocks}
}

// syncFirewall answers `schild firewall run`: a long poll that returns the
// blocks that run as soon as they differ from what the firewall applied.
func (s *AgentAPIService) syncFirewall(w http.ResponseWriter, r *http.Request) {
	call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
	if call == nil {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return
	}
	if !contractapi.AllowsWrite(call.token.Scope, contractapi.OpSyncFirewall) {
		writeProblem(w, http.StatusForbidden, contractapi.CodeScopeRequired, "Only schild firewall run calls this, with a token of scope firewall:sync: schild token add --scope firewall:sync --expires 365d --label firewall")
		return
	}
	handoff := s.Firewall
	if handoff == nil || handoff.Blocks == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "Address blocks are not available on this gateway.")
		return
	}
	var req firewall.SyncRequest
	if !readExceptionBody(w, r, &req) {
		return
	}
	if len(req.Applied) > 16 || req.Held < 0 || len(req.Table) > 64 || len(req.Version) > 128 || len([]rune(req.Error)) > 300 || hasControl(req.Error+req.Table+req.Version) {
		writeProblem(w, http.StatusBadRequest, "invalid", "applied (a revision), held, table, version and error in one line.")
		return
	}
	handoff.record(req, s.now())
	wait, poll := handoff.Wait, handoff.poll
	if wait <= 0 {
		wait = firewall.Wait
	}
	if poll <= 0 {
		poll = time.Second
	}
	answer := handoff.answer()
	if answer.Revision == req.Applied {
		deadline := time.NewTimer(wait)
		defer deadline.Stop()
		tick := time.NewTicker(poll)
		defer tick.Stop()
	wait:
		for {
			select {
			case <-r.Context().Done():
				return
			case <-s.stopping:
				// Answered as after the whole wait: the next call goes to the
				// config that runs then.
				break wait
			case <-deadline.C:
				break wait
			case <-tick.C:
				if answer = handoff.answer(); answer.Revision != req.Applied {
					break wait
				}
			}
		}
	}
	handoff.remember(answer.Revision, answer.Blocks)
	call.rows = len(answer.Blocks)
	writeJSON(w, answer)
}

func hasControl(s string) bool {
	for _, c := range s {
		if unicode.IsControl(c) {
			return true
		}
	}
	return false
}

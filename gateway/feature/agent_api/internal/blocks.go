package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	event_log "github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// Single blocks through the agent API (FEAT-13). An agent names an event, an
// incident or a client pseudonym; the address comes from what the gateway
// recorded, and neither the request nor the answer carries one. The decisions
// are contract: contractapi.CheckBlock and CheckLift. A block is in the engine
// before the answer returns, only its records are written in the background.

// maxLiftFlushWait is the longest a lift waits for the row of its block.
const maxLiftFlushWait = 2 * time.Second

// blockEvidence is what the gateway recorded for a target.
type blockEvidence struct {
	target  contractapi.BlockTarget
	ip      netip.Addr
	client  events.Client
	eventID string
	kind    string
}

func (s *AgentAPIService) listBlocks(w http.ResponseWriter, r *http.Request) {
	call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
	if call == nil {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return
	}
	if !s.hasBlocks() {
		writeProblem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	limit, ok := parseLimit(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	if source := q.Get("source"); source != "" && !blockSourcePattern.MatchString(source) {
		writeInvalidParameter(w, "source", "source name or prefix")
		return
	}
	sourceFilter := decisions.ParseSource(q.Get("source"))
	ncFilter, unknown := netclass.Parse(q.Get("net_class"))
	if q.Get("net_class") != "" && unknown != nil {
		writeInvalidParameter(w, "net_class", "known net class")
		return
	}

	d, cfg, token := s.Blocks, s.apiConfig, call.token
	now := s.now()
	d.mu.Lock()
	budget := d.budget(token.ID, cfg.BlockWritesPerHourPerToken, cfg.MaxAgentBlocks, now)
	d.mu.Unlock()

	running := d.blocks.Running()
	items := make([]contractapi.ActiveBlock, 0, min(len(running), limit))
	total := 0
	for _, block := range running {
		if !sourceFilter.IsZero() && !sourceFilter.Covers(block.Source) {
			continue
		}
		netClass := block.NetClass.OrUnknown()
		if !ncFilter.IsZero() && netClass != ncFilter {
			continue
		}
		total++
		if len(items) >= limit {
			continue
		}
		pseudonym, network := s.pseudonymAndNetwork(block.Key.Addr().String())
		durS := min(max(int(block.Duration/time.Second), 1), events.MaxBlockHostingS)
		item := contractapi.ActiveBlock{
			ClientPseudonym: pseudonym,
			ClientNet:       network,
			NetClass:        netClass,
			Source:          block.Source,
			Since:           formatTime(block.Since),
			Until:           formatTime(block.Until),
			DurationS:       durS,
			Level:           block.Level,
			Persisted:       block.Persisted,
		}
		if block.Incident.WellFormed() {
			item.Incident = block.Incident
		}
		if uuidPattern.MatchString(block.EventID) {
			item.EventID = block.EventID
		}
		items = append(items, item)
	}
	call.rows = len(items)
	setBlockBudgetHeaders(w, budget)
	writeJSON(w, contractapi.BlockList{Items: items, Total: total, Budget: budgetStatus(budget)})
}

func (s *AgentAPIService) createBlock(w http.ResponseWriter, r *http.Request) {
	call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
	if call == nil {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return
	}
	if !contractapi.AllowsWrite(call.token.Scope, contractapi.OpCreateBlock) {
		refuseBlock(w, contractapi.CheckBlock(contractapi.BlockInput{Scope: call.token.Scope}))
		return
	}
	if !s.hasBlocks() {
		writeProblem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	var req contractapi.BlockRequest
	if !readBlockBody(w, r, &req) {
		return
	}
	if !oneTarget(req.Target) || !validReason(req.Reason) {
		writeProblem(w, http.StatusBadRequest, "invalid", "Name exactly one target. The reason has at most 300 characters and no control characters.")
		return
	}
	var evidence *blockEvidence
	if req.Target.Address != "" {
		if call.token.Scope != contractapi.ScopeFleetBlocks {
			writeProblem(w, http.StatusForbidden, contractapi.CodeScopeRequired, "Direct IP blocks require scope fleet:blocks.")
			return
		}
		var ok bool
		evidence, ok = s.resolveFleetAddress(req.Target.Address)
		if !ok {
			writeProblem(w, http.StatusBadRequest, "invalid", "target.address must be a valid IPv4 or IPv6 address.")
			return
		}
	} else {
		var err error
		evidence, err = s.findTarget(r.Context(), req.Target)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", "The target could not be read.")
			return
		}
	}
	d, cfg, token := s.Blocks, s.apiConfig, call.token
	now := s.now()
	// One decision at a time: the budget and the cap count what the last one did.
	d.mu.Lock()
	defer d.mu.Unlock()
	if evidence.ip.IsValid() {
		if _, ok := d.blocks.RunningFor(evidence.ip); ok {
			evidence.target.Running = true
		}
	}
	budget := d.budget(token.ID, cfg.BlockWritesPerHourPerToken, cfg.MaxAgentBlocks, now)
	verdict := contractapi.CheckBlock(contractapi.BlockInput{Scope: token.Scope, Mode: d.mode(), DurationS: req.DurationS, Reason: req.Reason, Target: evidence.target,
		Budget: budget})
	if !verdict.Allowed {
		setBlockBudgetHeaders(w, budget)
		refuseBlock(w, verdict)
		return
	}
	pseudonym, network := s.pseudonymAndNetwork(evidence.ip.String())
	result := contractapi.BlockResult{Effect: *verdict.Effect, Changed: verdict.Changed, ClientPseudonym: pseudonym, ClientNet: network, NetClass: evidence.target.NetClass.OrUnknown(),
		DurationS: req.DurationS, Persisted: verdict.Persisted}
	if verdict.LimitedBy != nil {
		result.LimitedBy = *verdict.LimitedBy
	}
	if !verdict.CountsBudget { // a running block stands
		setBlockBudgetHeaders(w, budget)
		running, _ := d.blocks.RunningFor(evidence.ip)
		s.answerRunning(w, result, running)
		return
	}
	dur := time.Duration(req.DurationS) * time.Second
	reason := contractapi.Sanitize(req.Reason, contractapi.MaxReason)
	id := msg.NewID()
	data := events.AgentBlockSet{Effect: *verdict.Effect, Client: evidence.client, KeyBits: keyBits(evidence.ip), DurationS: req.DurationS, TargetKind: evidence.kind, EvidenceEventID: evidence.eventID,
		TokenID: token.ID, TokenLabel: token.Label, Reason: reason}
	if req.Target.Address != "" {
		data.Actor = author.Fleet
	}
	if verdict.Changed {
		running, created := d.blocks.Set(behaviour.NewBlock{Client: evidence.ip, By: decisions.Agent(token.ID), NetClass: result.NetClass, Duration: dur, EventID: id, Time: now})
		if !created { // a scenario was faster
			setBlockBudgetHeaders(w, budget)
			result.Changed, result.Persisted = false, false
			s.answerRunning(w, result, running)
			return
		}
		result.Incident = running.Incident
		until := formatTime(running.Until)
		result.Until, data.Until, data.Persisted, data.Incident = &until, until, verdict.Persisted, result.Incident
		// The block runs in the engine and is kept by its writer, not by
		// this call: the entry is written before the answer.
		entry := entryOf(r, "block.set")
		entry.Subject, entry.Reason = result.Incident.String(), reason
		switch {
		case auditUUIDPattern.MatchString(req.Target.EventID):
			entry.Event = req.Target.EventID
		case req.Target.Incident.WellFormed():
			entry.Incident = req.Target.Incident
		}
		entry.After = map[string]any{"client": evidence.ip.String(), "duration_s": req.DurationS, "until": until, "effect": *verdict.Effect}
		// The block runs: its incident is stored whether the entry can be
		// written or not, or the block could not be found and released.
		d.Incident(&stored_events.Incident{Incident: result.Incident, EventID: id, Time: now, IP: evidence.ip.String(), Status: "blocked", Reason: "agent " + token.Label + ": " + reason,
			Sources: []decisions.Source{decisions.Agent(token.ID)}})
		if !s.auditWritten(w, s.auditLog.Write(r.Context(), entry)) {
			return
		}
	}
	d.spend(token.ID, now)
	setBlockBudgetHeaders(w, d.budget(token.ID, cfg.BlockWritesPerHourPerToken, cfg.MaxAgentBlocks, now))
	result.EventID = id
	d.emit(id, events.BlockSet, now, data, event_log.Index{IP: evidence.ip.String(), Country: evidence.client.Geo.Country, ASN: evidence.client.Geo.ASN, Outcome: blockOutcome(*verdict.Effect),
		Incident: result.Incident, Summary: "agent block " + verdict.Effect.String()})
	writeJSON(w, result)
}

// answerRunning answers with the block that stands.
func (s *AgentAPIService) answerRunning(w http.ResponseWriter, result contractapi.BlockResult, running behaviour.Block) {
	until := formatTime(running.Until)
	result.Until, result.Incident, result.Persisted = &until, running.Incident, running.Persisted
	result.DurationS = min(max(int(running.Duration/time.Second), contractapi.MinBlockS), events.MaxBlockHostingS)
	if result.NetClass.IsZero() {
		result.NetClass = running.NetClass.OrUnknown()
	}
	writeJSON(w, result)
}

func (s *AgentAPIService) liftBlock(w http.ResponseWriter, r *http.Request) {
	call, _ := r.Context().Value(agentCallKey{}).(*agentCall)
	if call == nil {
		writeProblem(w, http.StatusForbidden, "forbidden", "Not part of the agent API.")
		return
	}
	if !contractapi.AllowsWrite(call.token.Scope, contractapi.OpLiftBlock) {
		refuseBlock(w, contractapi.CheckLift(contractapi.LiftInput{Scope: call.token.Scope}))
		return
	}
	if !s.hasBlocks() {
		writeProblem(w, http.StatusNotFound, "not_found", "Blocks are not available on this gateway.")
		return
	}
	var req contractapi.LiftRequest
	if !readBlockBody(w, r, &req) {
		return
	}
	if !validReason(req.Reason) {
		writeProblem(w, http.StatusBadRequest, "invalid", "The reason has at most 300 characters and no control characters.")
		return
	}
	id, _ := decisions.ParseIncident(r.PathValue("incident")) // another text is an incident that is missing
	incident, err := s.incidentToLift(r.Context(), id)
	status := "blocked"
	switch {
	case errors.Is(err, store.ErrNotFound):
		status = "missing"
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "internal", "The incident could not be read.")
		return
	case incident.Status == "unblocked":
		status = "unblocked"
	}
	d, cfg, token := s.Blocks, s.apiConfig, call.token
	now := s.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	running := s.blockLives(id)
	// The status of an incident says nothing about a block that still runs:
	// the end of a block on another node (its allowlist) travels with the
	// incident, and the group may hold the block all the same.
	if running && status == "unblocked" {
		status = "blocked"
	}
	verdict := contractapi.CheckLift(contractapi.LiftInput{Scope: token.Scope, Reason: req.Reason, Status: status, Running: running,
		Budget: d.budget(token.ID, cfg.BlockWritesPerHourPerToken, cfg.MaxAgentBlocks, now)})
	if !verdict.Allowed {
		refuseBlock(w, verdict)
		return
	}
	lifted := false
	if verdict.Changed {
		// A node of a group owes the group the lift: noted with the incident
		// before the block ends here, so it is not lost (store/outbox.go).
		// A single gateway notes no lift, and still opens the transaction:
		// the lift and its audit entry are one change.
		var err error
		lifted, err = d.blocks.Lift(id, func() error {
			return s.auditLog.Tx(r.Context(), func(ctx context.Context, rec *audit_log.Rec) error {
				e := entryOf(r, "block.lift")
				e.Subject, e.Incident, e.Reason = id.String(), id, contractapi.Sanitize(req.Reason, contractapi.MaxReason)
				if _, err := netip.ParseAddr(incident.IP); err == nil {
					e.Before = map[string]any{"client": incident.IP}
				}
				rec.Add(e)
				return stored_events.LiftIncidents(ctx, s.store, now, id)
			})
		})
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "internal", "The lift could not be stored.")
			return
		}
	}
	if lifted {
		d.spend(token.ID, now)
		var source decisions.Source
		if len(incident.Sources) > 0 {
			source = incident.Sources[0]
		}
		d.emit(msg.NewID(), events.BlockLifted, now, events.AgentBlockLifted{Incident: id, Source: source, TokenID: token.ID, TokenLabel: token.Label,
			Reason: contractapi.Sanitize(req.Reason, contractapi.MaxReason)}, event_log.Index{Incident: id, Summary: "agent block lifted"})
		// The stored row follows in the background; the answer already says so.
		incident.Status, incident.UnblockedAt = "unblocked", now
	}
	writeJSON(w, s.incident(r.Context(), incident))
}

// incidentToLift reads the incident of a lift. The row of a block follows it in
// the background, and an agent may lift right after it set the block: the block
// runs, so its row is what is late. It is written first, because the end of the
// block marks that row and a row that comes later would stay blocked for good.
// Should it not come (a full queue), the block can still be lifted.
func (s *AgentAPIService) incidentToLift(ctx context.Context, id decisions.Incident) (*stored_events.Incident, error) {
	in, err := stored_events.GetIncident(ctx, s.store, id)
	if !errors.Is(err, store.ErrNotFound) || !s.blockLives(id) {
		return in, err
	}
	if f := s.Blocks.FlushIncidents; f != nil {
		wait, cancel := context.WithTimeout(ctx, maxLiftFlushWait)
		defer cancel()
		f(wait)
		if in, err = stored_events.GetIncident(ctx, s.store, id); !errors.Is(err, store.ErrNotFound) {
			return in, err
		}
	}
	return &stored_events.Incident{Incident: id, Time: s.now(), Status: "blocked"}, nil
}

// blockLives reports whether the block of an incident runs here or in the group.
func (s *AgentAPIService) blockLives(incident decisions.Incident) bool {
	_, live := s.Blocks.blocks.OfIncident(incident)
	return live
}

// resolveFleetAddress builds evidence for a cross-gateway fleet block (RFC-0146,
// ADR-0013). All CheckBlock guardrails (allowlist, private/shared ranges, caps)
// still apply on this gateway.
//
// A zoned IPv6 literal (fe80::1%eth0) is refused: the zone is an interface
// name of the sender's host, not part of the client, and the same guardrail
// holds in the dashboard (see dashboard/internal/blocks.go).
func (s *AgentAPIService) resolveFleetAddress(raw string) (*blockEvidence, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return nil, false
	}
	ip := addr.Unmap()
	d := s.Blocks
	nc := d.NetClass(ip)
	e := &blockEvidence{
		kind: "address",
		ip:   ip,
		client: events.Client{
			IP:          ip.String(),
			Attribution: "trusted_proxy",
			Geo:         events.Geo{NetClass: nc},
		},
		target: contractapi.BlockTarget{
			Exists:      true,
			Address:     ip.String(),
			Attribution: "trusted_proxy",
			NetClass:    nc,
			Own:         d.isOwn(ip),
			Released:    d.isReleased(ip),
		},
	}
	if _, ok := d.blocks.RunningFor(ip); ok {
		e.target.Running = true
	}
	return e, true
}

// findTarget looks up the named target. A store error is an error; a name
// nothing stands behind leaves Exists false.
func (s *AgentAPIService) findTarget(ctx context.Context, name contractapi.BlockTargetName) (*blockEvidence, error) {
	evidence := &blockEvidence{}
	switch {
	case name.EventID != "":
		evidence.kind = "event"
		row, err := stored_events.GetEvent(ctx, s.store, name.EventID)
		if errors.Is(err, store.ErrNotFound) {
			return evidence, nil
		}
		if err != nil {
			return nil, err
		}
		s.readEvidence(evidence, row, row.IP, row.Time)
	case !name.Incident.IsZero():
		evidence.kind = "incident"
		in, err := stored_events.GetIncident(ctx, s.store, name.Incident)
		if errors.Is(err, store.ErrNotFound) {
			return evidence, nil
		}
		if err != nil {
			return nil, err
		}
		row, err := stored_events.GetEvent(ctx, s.store, in.EventID)
		if errors.Is(err, store.ErrNotFound) {
			row = &stored_events.EventRow{ID: in.EventID}
		} else if err != nil {
			return nil, err
		}
		s.readEvidence(evidence, row, in.IP, in.Time)
	default:
		evidence.kind = "pseudonym"
		rows, err := stored_events.RecentAddresses(ctx, s.store, contractapi.MaxScanRows)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, a := range rows {
			if seen[a.IP] {
				continue
			}
			seen[a.IP] = true
			if p, _ := s.pseudonymAndNetwork(a.IP); p != name.ClientPseudonym {
				continue
			}
			row, err := stored_events.GetEvent(ctx, s.store, a.EventID)
			if err != nil {
				return nil, err
			}
			s.readEvidence(evidence, row, row.IP, row.Time)
			break
		}
	}
	return evidence, nil
}

// readEvidence reads the address of an event row into evidence.
func (s *AgentAPIService) readEvidence(evidence *blockEvidence, row *stored_events.EventRow, ip string, at time.Time) {
	d := s.Blocks
	evidence.target.Exists = true
	evidence.eventID = row.ID
	addr, err := netip.ParseAddr(ip)
	if err != nil || s.now().Sub(at) > contractapi.BlockEvidenceWindow {
		evidence.target.Gone = true
		return
	}
	evidence.ip = addr.Unmap()
	var body struct {
		Data struct {
			Client events.Client `json:"client"`
		} `json:"data"`
	}
	if json.Unmarshal(row.Body, &body) == nil {
		evidence.client = body.Data.Client
		evidence.target.Attribution = evidence.client.Attribution
	}
	evidence.client.IP = evidence.ip.String()
	evidence.target.Address = evidence.ip.String()
	evidence.target.NetClass = evidence.client.Geo.NetClass
	if nc := d.NetClass(evidence.ip); !nc.IsZero() {
		evidence.target.NetClass = nc
	}
	evidence.target.Own = d.isOwn(evidence.ip)
	evidence.target.Released = d.isReleased(evidence.ip)
	if _, ok := d.blocks.RunningFor(evidence.ip); ok {
		evidence.target.Running = true
	}
}

// blockProblems holds the words of a refusal.
var blockProblems = map[string]string{
	"not_found":                    "Nothing of that name on this gateway. A visitor pseudonym of the request ring has no address behind it: use the event_id of the record.",
	"invalid":                      "The body needs target, duration_s of at least 60 and a reason.",
	contractapi.CodeTargetGone:     "The address is no longer stored, or the evidence is older than 7 days.",
	contractapi.CodeUnreliable:     "The address was not attributed by the TCP peer or a trusted proxy, so it could name a victim.",
	contractapi.CodePrivateAddress: "This is a private or special address.",
	contractapi.CodeOwnAddress:     "This address is on the allowlist, belongs to the gateway or is a trusted proxy.",
	contractapi.CodeSharedAddress:  "Many people share this address (cgnat, mobile, tor).",
	contractapi.CodeReleased:       "The operator released this client. An agent does not overrule that.",
	contractapi.CodeBlockBudget:    "This token used up its block writes for this hour.",
	contractapi.CodeBlockCap:       "The most agent blocks this gateway keeps are running.",
	contractapi.CodeNoRunningBlock: "This incident has no running block: a single request the WAF refused has nothing to lift.",
}

func refuseBlock(w http.ResponseWriter, v contractapi.BlockVerdict) {
	code := *v.Code
	if v.RetryAfter != nil {
		w.Header().Set("Retry-After", strconv.Itoa(*v.RetryAfter))
	}
	detail := blockProblems[code]
	switch code {
	case contractapi.CodeScopeRequired:
		detail = "This token may only read. Create one on the host: schild token add --scope blocks:write --expires 90d --label NAME"
	case contractapi.CodeDurationOver:
		detail = fmt.Sprintf("The longest block for this net class is %d seconds.", *v.MaxDurationS)
	}
	writeProblem(w, v.Status, code, detail)
}

// readBlockBody reads the JSON body of a block write into v.
func readBlockBody(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeProblem(w, http.StatusBadRequest, "invalid", "Content-Type must be application/json.")
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, contractapi.MaxBlockBody+1))
	if err != nil || len(body) > contractapi.MaxBlockBody {
		writeProblem(w, http.StatusBadRequest, "invalid", "The body is limited to 1 KiB.")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", blockProblems["invalid"])
		return false
	}
	return true
}

// validReason: the text is free, its shape is not (OpenAPI pattern).
func validReason(s string) bool {
	if utf8.RuneCountInString(s) > contractapi.MaxReason {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func oneTarget(n contractapi.BlockTargetName) bool {
	c := 0
	for _, v := range []string{n.EventID, n.Incident.String(), n.ClientPseudonym, n.Address} {
		if v != "" {
			c++
		}
	}
	return c == 1
}

var blockSourcePattern = regexp.MustCompile(`^[a-z0-9:_-]{1,64}$`)

func budgetStatus(b contractapi.BlockBudget) contractapi.BlockBudgetStatus {
	rem := max(b.WritesPerHour-b.WritesUsed, 0)
	return contractapi.BlockBudgetStatus{
		WritesPerHour:   b.WritesPerHour,
		WritesUsed:      b.WritesUsed,
		WritesRemaining: rem,
		MaxBlocks:       b.MaxBlocks,
		Running:         b.Running,
		OldestWriteAgeS: b.OldestWriteAgeS,
	}
}

func setBlockBudgetHeaders(w http.ResponseWriter, b contractapi.BlockBudget) {
	s := budgetStatus(b)
	w.Header().Set("X-Block-Budget-Limit", strconv.Itoa(s.WritesPerHour))
	w.Header().Set("X-Block-Budget-Remaining", strconv.Itoa(s.WritesRemaining))
	w.Header().Set("X-Block-Cap-Limit", strconv.Itoa(s.MaxBlocks))
	w.Header().Set("X-Block-Cap-Running", strconv.Itoa(s.Running))
}

func blockOutcome(effect rules.Effect) string {
	if effect == rules.EffectWouldBlock {
		return "would_block"
	}
	return "blocked"
}

func keyBits(ip netip.Addr) int {
	return max(behaviour.BlockKey(ip).Bits(), 0)
}

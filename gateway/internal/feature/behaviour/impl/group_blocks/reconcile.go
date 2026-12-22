package group_blocks

import (
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// reconcileBudget tracks how many blocks a reconciliation round may still
// publish and how much room the held block table has left.
type reconcileBudget struct {
	sent int
	room int
}

// allow reports whether one more publish fits into blocksPerTick and the
// remaining room below maxBlocks.
func (b *reconcileBudget) allow() bool {
	return b.sent < blocksPerTick && b.sent < b.room
}

// Reconcile runs one reconciliation round at s.Now(): it prunes expired
// erasures, held blocks, and lifts, classifies every running local block into
// forget/lift/drop/publish actions, and collects clients that hold a block but
// have none running.
func (s *State) Reconcile(opts ReconcileOptions) ReconcilePlan {
	now := s.Now()
	s.pruneErased(now)
	erasures := s.hasErasures()
	s.pruneExpired(now)

	var plan ReconcilePlan
	runs := make(map[Key]bool, len(opts.Running))
	budget := reconcileBudget{room: int(s.maxBlocks()) - len(s.held)}

	for _, rb := range opts.Running {
		s.reconcileRunning(&plan, runs, &budget, opts, now, erasures, rb)
	}

	if !opts.ObserveMode {
		s.appendStartClients(&plan, runs)
	}
	return plan
}

// reconcileRunning classifies one running local block into a reconcile action
// and records the client as running when it is started or taken over.
func (s *State) reconcileRunning(plan *ReconcilePlan, runs map[Key]bool, budget *reconcileBudget, opts ReconcileOptions, now time.Time, erasures bool, rb behaviour.Block) {
	if erasures && s.ErasedBefore(rb.Key, rb.Since) {
		plan.ForgetKeys = append(plan.ForgetKeys, rb.Key)
		return
	}
	if _, lifted := s.lifted[rb.Incident]; lifted || (opts.LiftsWaiting && opts.LiftNoted != nil && opts.LiftNoted(rb.Incident)) {
		plan.LiftIncidents = append(plan.LiftIncidents, rb.Incident)
		return
	}
	held := s.held[rb.Incident]
	if held != nil && held.Key == rb.Key && opts.HasAnyExceptions && isExcepted(rb.Key, rb.Scenario, !rb.Taken, opts.HasException, now) {
		plan.DropIncidents = append(plan.DropIncidents, rb.Incident)
		return
	}
	if rb.Taken {
		if held == nil || held.Key != rb.Key {
			plan.DropIncidents = append(plan.DropIncidents, rb.Incident)
			return
		}
		runs[rb.Key] = true
		return
	}
	runs[rb.Key] = true
	if rb.Incident == "" || held != nil {
		return
	}
	if !budget.allow() {
		s.waiting++
		return
	}
	until := rb.Until.UTC().Truncate(time.Second)
	if !until.After(now) {
		return
	}
	budget.sent++
	plan.Publish = append(plan.Publish, publishCandidate(rb, opts.NodeName, until))
}

// publishCandidate builds the block and cluster record for one locally decided
// running block. The caller must have checked the round budget and that until
// is still in the future.
func publishCandidate(rb behaviour.Block, nodeName string, until time.Time) PublishCandidate {
	bits := rb.Key.Bits()
	b := &Block{
		Key:      rb.Key,
		Bits:     bits,
		Scenario: rb.Scenario,
		Since:    rb.Since,
		Until:    until,
		Level:    rb.Level,
		Incident: rb.Incident,
		EventID:  rb.EventID,
		NetClass: rb.NetClass,
		Duration: rb.Duration,
		Node:     nodeName,
		Self:     true,
	}
	rec := contract.IncidentBlock{
		Client:    rb.Key.Addr().String(),
		Bits:      bits,
		Scope:     contract.ScopeGateway,
		Source:    rb.Source(),
		Level:     rb.Level,
		Since:     contract.TimeText(rb.Since),
		Until:     contract.TimeText(until),
		DurationS: max(int(rb.Duration/time.Second), 1),
		EventID:   rb.EventID,
		NetClass:  rb.NetClass,
		Node:      nodeName,
	}
	return PublishCandidate{Block: b, Record: rec}
}

// appendStartClients appends every client that holds a block but has none
// running to the plan's StartClients.
func (s *State) appendStartClients(plan *ReconcilePlan, runs map[Key]bool) {
	for key := range s.clients {
		if !runs[key] {
			plan.StartClients = append(plan.StartClients, key)
		}
	}
}

package impl

import (
	"sync"
	"sync/atomic"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

// HumanCheckState holds the policies and the keys in force, and remembers the solutions. It
// outlives a reload of the config, so that a solution counts once: the service of the config
// before still answers requests, and a change through one is in force for both.
type HumanCheckState struct {
	// state
	current    atomic.Pointer[PersistentHumanCheckState]
	changeLock sync.Mutex // around changes of current and of schild.db
	loaded     bool       // HumanCheckService.Load has read schild.db

	counts [countInvalid + 1]atomic.Uint64 // by humanCheckOutcome

	// instantiated
	solutions *solutionLimiter
}

// humanCheckOutcome is a number of HumanCheckCounters.
type humanCheckOutcome uint8

const (
	countServed humanCheckOutcome = iota
	countPassed
	countNoJS
	countInvalid
)

// NewHumanCheckState has keys of its own and no policy, until PutInForce brings those of
// schild.db.
func NewHumanCheckState() *HumanCheckState {
	state := &HumanCheckState{solutions: newSolutionLimiter()}
	state.current.Store(NewPersistentHumanCheckState(time.Now()))
	return state
}

// PutInForce does not write next to schild.db. What is missing in it, it makes anew.
func (g *HumanCheckState) PutInForce(next *PersistentHumanCheckState) {
	if next == nil {
		return
	}
	if !hc.ValidPrefix(next.Prefix) {
		next.Prefix = hc.NewPrefix()
	}
	if len(next.ChallengeKey) == 0 || len(next.ClearanceKey) == 0 {
		fresh := NewPersistentHumanCheckState(time.Now())
		if len(next.ChallengeKey) == 0 {
			next.ChallengeKey = fresh.ChallengeKey
		}
		if len(next.ClearanceKey) == 0 {
			next.ClearanceKey = fresh.ClearanceKey
		}
	}
	if next.Entries == nil {
		next.Entries = map[string]*humancheck.StoredHumanCheckPolicy{}
	}
	g.current.Store(next)
}

// Current returns the copy in force. Do not change it.
func (g *HumanCheckState) Current() *PersistentHumanCheckState { return g.current.Load() }

// inForce returns the policy of a website, nil without one, and the keys. Both are never
// changed.
func (g *HumanCheckState) inForce(website string) (*humancheck.StoredHumanCheckPolicy, *HumanCheckKeys) {
	current := g.current.Load()
	return current.Entries[website], &current.HumanCheckKeys
}

func (g *HumanCheckState) count(outcome humanCheckOutcome) { g.counts[outcome].Add(1) }

// Lookup returns the policy of website, nil without one.
func (g *HumanCheckState) Lookup(website string) *humancheck.StoredHumanCheckPolicy {
	if g == nil {
		return nil
	}
	return g.current.Load().Entries[website]
}

// PolicyOf returns the policy of a website, with the default for what it leaves open. Without
// one the check is off, and UpdatedAt is zero.
func (g *HumanCheckState) PolicyOf(website string) humancheck.StoredHumanCheckPolicy {
	stored := g.Lookup(website)
	if stored == nil {
		stored = &humancheck.StoredHumanCheckPolicy{Policy: hc.Policy{Website: website, Mode: hc.ModeOff}}
	}
	withDefaults := *stored
	policy := &withDefaults.Policy
	if policy.UnderAttack.Scope == "" {
		policy.UnderAttack.Scope = hc.UnderAttackOff
	}
	if policy.ClearanceTTLS == 0 {
		policy.ClearanceTTLS = hc.DefaultClearanceS
	}
	if policy.Difficulty == 0 {
		policy.Difficulty = hc.DefaultDifficulty
	}
	return withDefaults
}

// Counts are those of all websites together.
func (g *HumanCheckState) Counts() humancheck.HumanCheckCounters {
	if g == nil {
		return humancheck.HumanCheckCounters{}
	}
	return humancheck.HumanCheckCounters{
		Served:  g.counts[countServed].Load(),
		Passed:  g.counts[countPassed].Load(),
		NoJS:    g.counts[countNoJS].Load(),
		Invalid: g.counts[countInvalid].Load(),
	}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*HumanCheckState) Destruct() error { return nil }

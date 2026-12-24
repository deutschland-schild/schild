package impl

import (
	"sync"
	"sync/atomic"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/for_hot_path"
)

// HumanCheckState holds the policies and the keys in force, and remembers the solutions. It
// outlives a reload of the config, so that a solution counts once: the service of the config
// before still answers requests, and a change through one is in force for both.
type HumanCheckState struct {
	// state
	current    atomic.Pointer[PersistentHumanCheckState]
	changeLock sync.Mutex // around changes of current and of schild.db
	loaded     bool       // HumanCheckService.Load has read schild.db

	counts [humancheck.CountInvalid + 1]atomic.Uint64 // by HumanCheckOutcome

	// instantiated
	solutions *for_hot_path.SolutionLimiter
}

// NewHumanCheckState has keys of its own and no policy, until PutInForce brings those of
// schild.db.
func NewHumanCheckState() *HumanCheckState {
	state := &HumanCheckState{solutions: for_hot_path.NewSolutionLimiter()}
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

func (g *HumanCheckState) InForce(website string) (*humancheck.StoredHumanCheckPolicy, *humancheck.HumanCheckKeys) {
	inForce := g.current.Load()
	return inForce.Entries[website], &inForce.HumanCheckKeys
}

func (g *HumanCheckState) Count(outcome humancheck.HumanCheckOutcome) { g.counts[outcome].Add(1) }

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
		Served:  g.counts[humancheck.CountServed].Load(),
		Passed:  g.counts[humancheck.CountPassed].Load(),
		NoJS:    g.counts[humancheck.CountNoJS].Load(),
		Invalid: g.counts[humancheck.CountInvalid].Load(),
	}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*HumanCheckState) Destruct() error { return nil }

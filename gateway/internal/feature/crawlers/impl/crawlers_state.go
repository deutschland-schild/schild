package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
)

// CrawlersState has the policies in force and counts what they did. It outlives a reload:
// the config before still answers requests, and a policy set through one of the two is in
// force for both.
type CrawlersState struct {
	// dependencies
	metricsRegistry *prometheus.Registry // shows the counts, set by LoadCrawlersState

	// state
	inForce    atomic.Pointer[policiesInForce]
	changeLock sync.Mutex // held from reading the policies to storing the next ones

	countsLock sync.Mutex // for countsOfWebsite, and held while policies are replaced
	// countsOfWebsite are by bot id. The ids stay in a reload: the catalogue belongs to
	// the build.
	countsOfWebsite map[string]*outcomeCounts
	since           time.Time // start of the counts
}

// policiesInForce is replaced as a whole: the bot ids in compiled are those of botCatalogue.
type policiesInForce struct {
	policies     *PersistentCrawlersState
	compiled     map[string]*CompiledPolicy // only websites whose policy blocks something
	botCatalogue bots.Bots                  // nil without one
}

// PersistentCrawlersState is what lies in schild.db: the policies by website id. The
// gateway reads it once, at its start, and keeps a copy in memory for the gate. A change
// is written to schild.db first, then it replaces the copy: a value in use is never
// changed, clone it.
type PersistentCrawlersState struct {
	Entries map[string]*StoredPolicy `json:"entries"`
}

// StoredPolicy is the policy of one website, and who set it last.
type StoredPolicy struct {
	Policy     cc.Policy `json:"policy"`
	UpdatedAt  time.Time `json:"updated_at"`
	Actor      string    `json:"actor"` // dashboard | agent
	User       string    `json:"user,omitempty"`
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
}

// StoreKey is the schild.db row of the policies.
const StoreKey = "crawler_policies_v1"

// LoadCrawlersState reads the policies from schild.db and shows the counts in the metrics
// of the gateway. The policies are in force once a CrawlersService has started, with its
// bot catalogue.
func LoadCrawlersState(ctx context.Context, core modules.SchildCore) (*CrawlersState, error) {
	policies := NewPersistentCrawlersState()
	stored, err := core.Store.Get(ctx, StoreKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return nil, fmt.Errorf("crawler policies: %w", err)
	default:
		if err := json.Unmarshal(stored, policies); err != nil {
			return nil, fmt.Errorf("crawler policies: %w", err)
		}
		if policies.Entries == nil {
			policies.Entries = map[string]*StoredPolicy{}
		}
	}
	state := NewCrawlersState(nil, time.Now())
	state.ReplacePolicies(policies)
	state.metricsRegistry = core.Metrics.Reg
	if err := state.metricsRegistry.Register(NewCrawlersCollector(state)); err != nil {
		core.Log.Warn("crawler policy: prometheus collector not registered", "err", err)
	}
	return state, nil
}

// NewCrawlersState has no policies yet. Without a botCatalogue (nil) nothing is blocked
// until useBotCatalogue.
func NewCrawlersState(botCatalogue bots.Bots, now time.Time) *CrawlersState {
	state := &CrawlersState{countsOfWebsite: map[string]*outcomeCounts{}, since: now.UTC()}
	state.inForce.Store(&policiesInForce{policies: NewPersistentCrawlersState(), compiled: map[string]*CompiledPolicy{}, botCatalogue: botCatalogue})
	return state
}

func NewPersistentCrawlersState() *PersistentCrawlersState {
	return &PersistentCrawlersState{Entries: map[string]*StoredPolicy{}}
}

// Destruct takes the counts out of the metrics, when no config uses them any more.
func (c *CrawlersState) Destruct() error {
	c.metricsRegistry.Unregister(NewCrawlersCollector(c))
	return nil
}

func (c *CrawlersState) CountingSince() time.Time { return c.since }

// BotCatalogue is the one the policies are compiled for, nil without one.
func (c *CrawlersState) BotCatalogue() bots.Bots { return c.inForce.Load().botCatalogue }

// isKnownBot reports whether id is the name of a bot in the catalogue.
func (c *CrawlersState) isKnownBot(id string) bool {
	botCatalogue := c.BotCatalogue()
	if botCatalogue == nil {
		return false
	}
	_, ok := botCatalogue.BotID(id)
	return ok
}

// CurrentPolicies returns the copy in force. Do not change it.
func (c *CrawlersState) CurrentPolicies() *PersistentCrawlersState { return c.inForce.Load().policies }

// StoredPolicyOf returns nil for a website without a policy.
func (c *CrawlersState) StoredPolicyOf(website string) *StoredPolicy {
	return c.CurrentPolicies().Entries[website]
}

// CrawlerPolicy returns the policy the gate checks a request against, nil when the
// website blocks no crawler.
func (c *CrawlersState) CrawlerPolicy(website string) crawlers.CrawlerPolicy {
	if policy := c.CompiledPolicyOf(website); policy != nil {
		return policy
	}
	return nil // not a nil *Table: the gate compares with nil
}

// CompiledPolicyOf returns nil when the policy of a website blocks nothing: the request
// goes on unchanged. It does not allocate.
func (c *CrawlersState) CompiledPolicyOf(website string) *CompiledPolicy {
	if c == nil {
		return nil
	}
	inForce := c.inForce.Load()
	if len(inForce.compiled) == 0 {
		return nil
	}
	return inForce.compiled[website]
}

// ReplacePolicies puts policies in force for the next request. Rules for bots the
// catalogue does not know (a later catalogue dropped them) are taken out of what is in
// force and returned, so that the policy can be changed again: the next change stores it
// without them.
func (c *CrawlersState) ReplacePolicies(policies *PersistentCrawlersState) (unknown []string) {
	c.countsLock.Lock()
	defer c.countsLock.Unlock()
	return c.compileAndSwap(policies, c.BotCatalogue())
}

// useBotCatalogue compiles the policies in force for another catalogue. With nil they stay
// as they are and block nothing. It returns unknown bots like ReplacePolicies.
func (c *CrawlersState) useBotCatalogue(botCatalogue bots.Bots) (unknown []string) {
	c.countsLock.Lock()
	defer c.countsLock.Unlock()
	return c.compileAndSwap(c.CurrentPolicies(), botCatalogue)
}

// compileAndSwap: countsLock is held.
func (c *CrawlersState) compileAndSwap(policies *PersistentCrawlersState, botCatalogue bots.Bots) (unknown []string) {
	compiled := map[string]*CompiledPolicy{}
	if botCatalogue == nil {
		c.inForce.Store(&policiesInForce{policies: policies, compiled: compiled})
		return nil
	}
	policies, unknown = withoutUnknownBots(policies, botCatalogue)
	for website, stored := range policies.Entries {
		policy := compilePolicy(stored.Policy, botCatalogue)
		if policy == nil {
			continue
		}
		policy.counts = c.countsOfWebsite[website]
		if policy.counts == nil {
			policy.counts = newOutcomeCounts(botCatalogue.NumBots())
			c.countsOfWebsite[website] = policy.counts
		}
		compiled[website] = policy
	}
	c.inForce.Store(&policiesInForce{policies: policies, compiled: compiled, botCatalogue: botCatalogue})
	return unknown
}

// withoutUnknownBots returns policies without rules for bots the catalogue does not know
// (a copy when there were any), and those bots, sorted.
func withoutUnknownBots(policies *PersistentCrawlersState, botCatalogue bots.Bots) (*PersistentCrawlersState, []string) {
	var unknown []string
	for _, stored := range policies.Entries {
		for id := range stored.Policy.Bots {
			if _, ok := botCatalogue.BotID(id); !ok {
				unknown = append(unknown, id)
			}
		}
	}
	if len(unknown) == 0 {
		return policies, nil
	}
	policies = policies.clone()
	for _, stored := range policies.Entries {
		for id := range stored.Policy.Bots {
			if _, ok := botCatalogue.BotID(id); !ok {
				delete(stored.Policy.Bots, id)
			}
		}
		stored.Policy = stored.Policy.Normalize()
	}
	sort.Strings(unknown)
	return policies, unknown
}

// OutcomesOf returns what the policy of a website did, for bots with a count.
func (c *CrawlersState) OutcomesOf(website string) []BotOutcomeCounts {
	c.countsLock.Lock()
	counts := c.countsOfWebsite[website]
	c.countsLock.Unlock()
	if counts == nil {
		return nil
	}
	var out []BotOutcomeCounts
	for id := range counts.ofBot {
		blocked, wouldBlock := counts.ofBot[id][outcomeBlocked].Load(), counts.ofBot[id][outcomeWouldBlock].Load()
		if blocked != 0 || wouldBlock != 0 {
			out = append(out, BotOutcomeCounts{Bot: uint16(id), Blocked: blocked, WouldBlock: wouldBlock})
		}
	}
	return out
}

// totalOutcomes is the sum over all websites, by bot.
func (c *CrawlersState) totalOutcomes() []BotOutcomeCounts {
	c.countsLock.Lock()
	defer c.countsLock.Unlock()
	totals := map[uint16]*BotOutcomeCounts{}
	for _, counts := range c.countsOfWebsite {
		for id := range counts.ofBot {
			blocked, wouldBlock := counts.ofBot[id][outcomeBlocked].Load(), counts.ofBot[id][outcomeWouldBlock].Load()
			if blocked == 0 && wouldBlock == 0 {
				continue
			}
			total := totals[uint16(id)]
			if total == nil {
				total = &BotOutcomeCounts{Bot: uint16(id)}
				totals[uint16(id)] = total
			}
			total.Blocked += blocked
			total.WouldBlock += wouldBlock
		}
	}
	out := make([]BotOutcomeCounts, 0, len(totals))
	for _, total := range totals {
		out = append(out, *total)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bot < out[j].Bot })
	return out
}

// clone copies deep enough to change entries.
func (s *PersistentCrawlersState) clone() *PersistentCrawlersState {
	copied := &PersistentCrawlersState{Entries: make(map[string]*StoredPolicy, len(s.Entries))}
	for website, stored := range s.Entries {
		copiedPolicy := *stored
		copiedPolicy.Policy = stored.Policy.Clone()
		copied.Entries[website] = &copiedPolicy
	}
	return copied
}

var _ crawlers.CrawlerControl = (*CrawlersState)(nil)

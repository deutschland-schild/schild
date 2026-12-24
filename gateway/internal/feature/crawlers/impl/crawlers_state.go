package impl

import (
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
)

// CrawlersState has the policies in force and counts what they did. It outlives a reload:
// the config before still answers requests, and a policy set through one of the two is in
// force for both.
type CrawlersState struct {
	// state
	usesMetrics     sync.Once
	metricsRegistry *prometheus.Registry // shows the counts, nil until useMetrics

	inForce    atomic.Pointer[policiesInForce]
	changeLock sync.Mutex // held from reading the policies to storing the next ones
	loaded     bool       // CrawlersService.Load has read schild.db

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
	Entries map[string]*crawlers.StoredPolicy `json:"entries"`
}

// StoreKey is the schild.db row of the policies.
const StoreKey = "crawler_policies_v1"

// NewCrawlersState has no policies yet. Without a botCatalogue (nil) nothing is blocked
// until useBotCatalogue.
func NewCrawlersState(botCatalogue bots.Bots, now time.Time) *CrawlersState {
	state := &CrawlersState{countsOfWebsite: map[string]*outcomeCounts{}, since: now.UTC()}
	state.inForce.Store(&policiesInForce{policies: NewPersistentCrawlersState(), compiled: map[string]*CompiledPolicy{}, botCatalogue: botCatalogue})
	return state
}

func NewPersistentCrawlersState() *PersistentCrawlersState {
	return &PersistentCrawlersState{Entries: map[string]*crawlers.StoredPolicy{}}
}

// Destruct takes the counts out of the metrics, when no config uses them any more.
func (c *CrawlersState) Destruct() error {
	if c.metricsRegistry != nil {
		c.metricsRegistry.Unregister(NewCrawlersCollector(c))
	}
	return nil
}

// useMetrics shows the counts in m. Every config calls it, and the metrics are the same in
// each.
func (c *CrawlersState) useMetrics(m *metrics.Metrics, log *slog.Logger) {
	c.usesMetrics.Do(func() {
		c.metricsRegistry = m.Reg
		if err := c.metricsRegistry.Register(NewCrawlersCollector(c)); err != nil {
			log.Warn("crawler policy: prometheus collector not registered", "err", err)
		}
	})
}

// CountingSince is when the counts began.
func (c *CrawlersState) CountingSince() time.Time { return c.since }

// BotCatalogue is the one the policies are compiled for, nil without one.
func (c *CrawlersState) BotCatalogue() bots.Bots { return c.inForce.Load().botCatalogue }

// Catalogue returns the bots a policy can name. It has a version without the module schild.bots too, as the overview of the bots
// has it.
func (c *CrawlersState) Catalogue() (version string, entries []cc.CatalogueEntry) {
	entries = []cc.CatalogueEntry{}
	botCatalogue := c.BotCatalogue()
	if botCatalogue == nil {
		return "2000-01-01.0", entries
	}
	for id := 1; id <= botCatalogue.NumBots(); id++ {
		bot := botCatalogue.Bot(uint16(id))
		entries = append(entries, cc.CatalogueEntry{ID: bot.ID, Name: bot.Name, Operator: bot.Operator, Category: bot.Category, Verifiable: bot.Verify.Ranges != ""})
	}
	return botCatalogue.CatalogueVersion(), entries
}

// IsKnownBot reports whether id is the name of a bot in the catalogue.
func (c *CrawlersState) IsKnownBot(id string) bool {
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
func (c *CrawlersState) StoredPolicyOf(website string) *crawlers.StoredPolicy {
	return c.CurrentPolicies().Entries[website]
}

func (c *CrawlersState) CrawlerStage() hot_path.CrawlerStage {
	return for_hot_path.NewCrawlerStage(c)
}

// BotOf asks the catalogue the policies are compiled for.
func (c *CrawlersState) BotOf(userAgent string) uint16 {
	botCatalogue := c.BotCatalogue()
	if botCatalogue == nil {
		return 0
	}
	id, _ := botCatalogue.MatchUA(userAgent)
	return id
}

// CrawlerPolicy returns the policy a request is checked against, nil when the
// website blocks no crawler.
func (c *CrawlersState) CrawlerPolicy(website string) crawlers.CrawlerPolicy {
	if policy := c.CompiledPolicyOf(website); policy != nil {
		return policy
	}
	return nil // not a nil *CompiledPolicy: the stage compares with nil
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

// CountsOf returns what the policy of a website did, the most requests first: for the bots it
// names, and those with a count.
func (c *CrawlersState) CountsOf(website string) []cc.BotCount {
	ofBots := []cc.BotCount{}
	botCatalogue := c.BotCatalogue()
	if botCatalogue == nil {
		return ofBots
	}
	var policy cc.Policy
	if stored := c.StoredPolicyOf(website); stored != nil {
		policy = stored.Policy
	}
	counts := map[uint16]BotOutcomeCounts{}
	for _, count := range c.OutcomesOf(website) {
		counts[count.Bot] = count
	}
	named := map[uint16]bool{}
	for id := range policy.Bots {
		if number, ok := botCatalogue.BotID(id); ok {
			named[number] = true
		}
	}
	for id := 1; id <= botCatalogue.NumBots(); id++ {
		bot := botCatalogue.Bot(uint16(id))
		count, counted := counts[uint16(id)]
		if !counted && !named[uint16(id)] {
			continue
		}
		action := cc.Allow
		if cc.RuleFor(policy, bot.ID, bot.Category, "") != cc.RuleNone {
			action = cc.Block
		}
		ofBots = append(ofBots, cc.BotCount{Bot: bot.ID, Name: bot.Name, Category: bot.Category, Rule: action, Blocked: int64(count.Blocked), WouldBlock: int64(count.WouldBlock)})
	}
	sort.SliceStable(ofBots, func(i, j int) bool {
		x, y := ofBots[i], ofBots[j]
		if x.Blocked+x.WouldBlock != y.Blocked+y.WouldBlock {
			return x.Blocked+x.WouldBlock > y.Blocked+y.WouldBlock
		}
		return x.Bot < y.Bot
	})
	return ofBots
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
	copied := &PersistentCrawlersState{Entries: make(map[string]*crawlers.StoredPolicy, len(s.Entries))}
	for website, stored := range s.Entries {
		copiedPolicy := *stored
		copiedPolicy.Policy = stored.Policy.Clone()
		copied.Entries[website] = &copiedPolicy
	}
	return copied
}

var (
	_ crawlers.CalledFromHotPath    = (*CrawlersState)(nil)
	_ hot_path.ProvidesCrawlerStage = (*CrawlersState)(nil)
)

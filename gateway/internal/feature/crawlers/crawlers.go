// Package crawlers applies the crawler policy of each website in the gate
// (FEAT-07). The rules are contract/crawlers; this package compiles a
// policy into a table of one byte per catalogue bot id plus the
// impersonator switch, so the request path reads one pointer, one map entry
// and one byte, takes no lock and allocates nothing. It also counts per
// website, bot and outcome what the rules did since the start.
//
// The state lives in schild.db (StoreKey). Load reads it, a Service changes it
// and swaps the compiled tables in with Set.
package crawlers

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// StoreKey is the schild.db row of the policies.
const StoreKey = "crawler_policies_v1"

// Entry is the policy of one website as stored.
type Entry struct {
	Policy     cc.Policy `json:"policy"`
	UpdatedAt  time.Time `json:"updated_at"`
	Actor      string    `json:"actor"` // dashboard | agent
	User       string    `json:"user,omitempty"`
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
}

// PersistentCrawlersState is what lies in schild.db: the policies by website
// id. The gateway reads it once, at its start, and keeps
// a copy in memory for the gate. A change is written to schild.db first, then it
// replaces the copy: a value in use is never changed, Clone it.
type PersistentCrawlersState struct {
	Entries map[string]*Entry `json:"entries"`
}

func NewPersistentCrawlersState() *PersistentCrawlersState {
	return &PersistentCrawlersState{Entries: map[string]*Entry{}}
}

// Clone copies s deep enough to change entries.
func (s *PersistentCrawlersState) Clone() *PersistentCrawlersState {
	c := &PersistentCrawlersState{Entries: make(map[string]*Entry, len(s.Entries))}
	for k, e := range s.Entries {
		x := *e
		x.Policy = e.Policy.Clone()
		c.Entries[k] = &x
	}
	return c
}

// Rules a table answers.
const (
	RuleNone uint8 = iota
	RuleBot
	RuleCategory
	RuleImpersonator
)

// Outcomes counted per bot.
const (
	OutBlocked = iota
	OutWouldBlock
	nOut
)

// Table is the compiled policy of one website.
type Table struct {
	// act holds per bot id RuleNone, RuleBot or RuleCategory.
	act []uint8
	// imp: impersonators block.
	imp bool
	// ranges: per bot id, its operator publishes ranges (only those can be
	// impersonated).
	ranges []bool
	bots   modules.BotMatcher
	counts *Counts
}

// Counts are the outcomes of the rules of one website per bot id. They
// outlive a change of the policy.
type Counts struct {
	n [][nOut]atomic.Uint64
}

func newCounts(n int) *Counts { return &Counts{n: make([][nOut]atomic.Uint64, n+1)} }

// Add counts one request of bot id with outcome out (OutBlocked,
// OutWouldBlock). It does not allocate.
func (t *Table) Add(id uint16, out int) {
	if t == nil || int(id) >= len(t.counts.n) || out < 0 || out >= nOut {
		return
	}
	t.counts.n[id][out].Add(1)
}

// Rule returns the rule of t that blocks a request from address a that
// names bot id (0: no catalogue entry). The address is verified only when
// the impersonator rule needs it. Precedence as contract/crawlers.RuleFor:
// impersonator, then the bot, then its category. It does not allocate.
func (t *Table) Rule(id uint16, a netip.Addr) uint8 {
	if t == nil || id == 0 || int(id) >= len(t.act) {
		return RuleNone
	}
	if t.imp && t.ranges[id] && t.bots.Verify(id, a) == modules.BotMismatch {
		return RuleImpersonator
	}
	return t.act[id]
}

// CrawlersState holds the compiled tables of every website and the counts. It
// outlives a reload of the config: the instance of the config before still
// answers requests, and a policy set through one is in force for both.
type CrawlersState struct {
	cur atomic.Pointer[snapshot]
	// changes is held from reading the state to storing the next one.
	changes sync.Mutex

	mu sync.Mutex
	// counts are by bot id. The ids stay in a reload: the catalogue belongs to
	// the build.
	counts map[string]*Counts
	since  time.Time
}

// BotID returns the catalogue entry a User-Agent names (0: none) from a
// small cache of recent user agents. It does not allocate.
func (c *CrawlersState) BotID(ua string) uint16 {
	s := c.cur.Load()
	if s.bots == nil {
		return 0
	}
	return s.ua.id(ua)
}

// snapshot is what is in force, replaced as a whole: the bot ids in tables and
// ua are those of bots.
type snapshot struct {
	state  *PersistentCrawlersState
	tables map[string]*Table // only websites whose policy blocks something
	bots   modules.Bots      // the bot catalogue, nil without one
	// ua caches the bot id of recent user agents for a gate without a
	// monitor (the monitor has its own cache, shared with the record).
	ua *uaCache
}

// New returns a control without policies for the bot catalogue b (its ids and
// categories). nil: no catalogue, and nothing is blocked until UseBots.
func New(b modules.Bots, now time.Time) *CrawlersState {
	c := &CrawlersState{counts: map[string]*Counts{}, since: now.UTC()}
	c.cur.Store(&snapshot{state: NewPersistentCrawlersState(), tables: map[string]*Table{}, bots: b, ua: newUACache(b)})
	return c
}

// Since is the start of the counts.
func (c *CrawlersState) Since() time.Time { return c.since }

// Bots is the bot catalogue of the tables, nil without one.
func (c *CrawlersState) Bots() modules.Bots { return c.cur.Load().bots }

// Known reports whether id is a catalogue bot id.
func (c *CrawlersState) Known(id string) bool {
	b := c.Bots()
	if b == nil {
		return false
	}
	_, ok := b.BotID(id)
	return ok
}

// Current returns the copy in force. Do not change it.
func (c *CrawlersState) Current() *PersistentCrawlersState { return c.cur.Load().state }

// Lookup returns the table of a website, nil when its policy blocks
// nothing (the request goes on unchanged). It does not allocate.
func (c *CrawlersState) Lookup(website string) *Table {
	if c == nil {
		return nil
	}
	s := c.cur.Load()
	if len(s.tables) == 0 {
		return nil
	}
	return s.tables[website]
}

// Set compiles s and swaps it in; it is in force for the next request.
// Rules for bot ids the catalogue does not know (a later catalogue dropped
// them) are removed from the state in force and returned, so the stored
// policy can be changed again: the next write stores it without them.
func (c *CrawlersState) Set(s *PersistentCrawlersState) (unknown []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.cur.Load()
	return c.swap(s, cur.bots, cur.ua)
}

// UseBots compiles the policies in force for the bot catalogue b, nil for none:
// then they stay as they are and block nothing. It returns the unknown ids like
// Set.
func (c *CrawlersState) UseBots(b modules.Bots) (unknown []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.swap(c.Current(), b, newUACache(b))
}

func (c *CrawlersState) swap(s *PersistentCrawlersState, b modules.Bots, ua *uaCache) (unknown []string) {
	tables := map[string]*Table{}
	if b == nil {
		c.cur.Store(&snapshot{state: s, tables: tables})
		return nil
	}
	s, unknown = prune(s, b)
	for site, e := range s.Entries {
		t := compile(e.Policy, b)
		if t == nil {
			continue
		}
		t.counts = c.counts[site]
		if t.counts == nil {
			t.counts = newCounts(b.NumBots())
			c.counts[site] = t.counts
		}
		tables[site] = t
	}
	c.cur.Store(&snapshot{state: s, tables: tables, bots: b, ua: ua})
	return unknown
}

// prune returns s without rules for bot ids the catalogue does not know
// (a copy when there were any) and those ids, sorted.
func prune(s *PersistentCrawlersState, b modules.Bots) (*PersistentCrawlersState, []string) {
	var unknown []string
	for _, e := range s.Entries {
		for id := range e.Policy.Bots {
			if _, ok := b.BotID(id); !ok {
				unknown = append(unknown, id)
			}
		}
	}
	if len(unknown) == 0 {
		return s, nil
	}
	s = s.Clone()
	for _, e := range s.Entries {
		for id := range e.Policy.Bots {
			if _, ok := b.BotID(id); !ok {
				delete(e.Policy.Bots, id)
			}
		}
		e.Policy = e.Policy.Normalize()
	}
	sort.Strings(unknown)
	return s, unknown
}

// compile builds the table of a policy; nil when it blocks nothing.
func compile(p cc.Policy, known modules.Bots) *Table {
	if !p.Blocks() {
		return nil
	}
	n := known.NumBots()
	t := &Table{act: make([]uint8, n+1), ranges: make([]bool, n+1), imp: p.Impersonators == cc.Block, bots: known}
	blocked := false
	for id := 1; id <= n; id++ {
		b := known.Bot(uint16(id))
		t.ranges[id] = b.Verify.Ranges != ""
		switch {
		case p.Bots[b.ID] == cc.Block:
			t.act[id] = RuleBot
		case p.Bots[b.ID] == cc.Allow:
		case p.Categories[b.Category] == cc.Block:
			t.act[id] = RuleCategory
		}
		blocked = blocked || t.act[id] != RuleNone
	}
	if !blocked && !t.imp {
		return nil
	}
	return t
}

// Entry returns the stored policy of a website, nil without one.
func (c *CrawlersState) Entry(website string) *Entry {
	return c.Current().Entries[website]
}

// Count is what the rules did with one bot on one website.
type Count struct {
	Bot        uint16
	Blocked    uint64
	WouldBlock uint64
}

// Counts returns the non-zero counts of a website by bot id.
func (c *CrawlersState) Counts(website string) []Count {
	c.mu.Lock()
	n := c.counts[website]
	c.mu.Unlock()
	if n == nil {
		return nil
	}
	var out []Count
	for id := range n.n {
		b, w := n.n[id][OutBlocked].Load(), n.n[id][OutWouldBlock].Load()
		if b != 0 || w != 0 {
			out = append(out, Count{Bot: uint16(id), Blocked: b, WouldBlock: w})
		}
	}
	return out
}

// Totals returns the counts of every website summed per bot id (metrics).
func (c *CrawlersState) Totals() []Count {
	c.mu.Lock()
	defer c.mu.Unlock()
	sum := map[uint16]*Count{}
	for _, n := range c.counts {
		for id := range n.n {
			b, w := n.n[id][OutBlocked].Load(), n.n[id][OutWouldBlock].Load()
			if b == 0 && w == 0 {
				continue
			}
			x := sum[uint16(id)]
			if x == nil {
				x = &Count{Bot: uint16(id)}
				sum[uint16(id)] = x
			}
			x.Blocked += b
			x.WouldBlock += w
		}
	}
	out := make([]Count, 0, len(sum))
	for _, x := range sum {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bot < out[j].Bot })
	return out
}

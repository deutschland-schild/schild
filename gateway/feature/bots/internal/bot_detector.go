package internal

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/bots"
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/requests"
	bots_contract "github.com/deutschland-schild/schild/gateway/feature/bots"
	"github.com/deutschland-schild/schild/gateway/feature/bots/config"
	"github.com/deutschland-schild/schild/gateway/feature/bots/internal/published_ranges"
)

// BotDetector tells which bot of the catalogue a user agent names, and whether the address
// of the client belongs to that bot. It may be used by several goroutines at once; MatchUA
// and Verify do not allocate.
type BotDetector struct {
	// dependencies
	catalogue     *bots.Catalogue
	now           func() time.Time
	state         *BotsState
	verifyWith    bots.Options
	fetchesRanges bool // bots.ranges_fetch

	// instantiated
	userAgentMatcher *userAgentMatcher
	categoryOf       []uint8             // bot id -> category index
	rangeSetOf       []int16             // bot id -> index of the range set, -1 for none
	dnsSuffixesOf    [][]string          // bot id -> rdns_suffixes in lower case
	idOf             map[string]uint16   // name in the catalogue -> bot id
	reverseDNS       *reverseDNSVerifier // state.names, nil unless bots.verify.fcrdns
	// For the fetch of ranges. Tests replace them.
	rangesClient     *http.Client
	rangeSources     []published_ranges.Source
	fetchRangesEvery time.Duration

	// state
	knownUserAgents userAgentCache
	startLock       sync.Mutex         // for cancel
	cancel          context.CancelFunc // nil before Start
	running         sync.WaitGroup
}

// The results of Verify: 0 is "not a bot", the others are 1 + the index into contract/bots
// Verifications, as bots_contract.BotVerified and so on.
const (
	VerificationNone uint8 = iota
	VerificationVerified
	VerificationClaimed
	VerificationMismatch
	VerificationUnknownStale
)

// The two categories of user agents that name no bot, as indices into contract/monitoring
// BotCategories.
var (
	categoryLikelyAutomated = indexOf(cm.BotCategories, cm.CategoryLikelyAutomated)
	categoryLikelyBrowser   = indexOf(cm.BotCategories, cm.CategoryLikelyBrowser)
)

// shippedCatalogueJSON is written by `mise run //gateway:snapshot:bots` (feature/bots/gen) and
// checked in.
//
//go:embed catalogue.json
var shippedCatalogueJSON []byte

var mozillaPrefix = []byte("mozilla/")

const rangesUserAgent = "schild-ranges/0.1"

// NewBotDetector takes the shipped catalogue. It opens no connection; Start does, as far
// as cfg allows it.
func NewBotDetector(cfg config.BotsConfig, now func() time.Time) (*BotDetector, error) {
	catalogue, err := parseShippedCatalogue()
	if err != nil {
		return nil, err
	}
	return newBotDetectorWithState(catalogue, cfg, now, NewBotsState(now))
}

// NewBotDetectorFromCatalogue takes another catalogue, which has to be checked already. It
// is for tests and tools.
func NewBotDetectorFromCatalogue(catalogue *bots.Catalogue, cfg config.BotsConfig, now func() time.Time) (*BotDetector, error) {
	return newBotDetectorWithState(catalogue, cfg, now, NewBotsState(now))
}

// newBotDetectorWithState goes on with what the one of the config before has learned.
func newBotDetectorWithState(catalogue *bots.Catalogue, cfg config.BotsConfig, now func() time.Time, state *BotsState) (*BotDetector, error) {
	if now == nil {
		now = time.Now
	}
	if len(catalogue.Bots) > 1<<15 {
		return nil, fmt.Errorf("bot catalogue: %d bots", len(catalogue.Bots))
	}
	detector := &BotDetector{catalogue: catalogue, userAgentMatcher: newUserAgentMatcher(catalogue), now: now, state: state, idOf: map[string]uint16{}, knownUserAgents: userAgentCache{seed: maphash.MakeSeed()},
		verifyWith:    bots.Options{Ranges: cfg.RangesOn(), FCrDNS: cfg.FCrDNSOn()},
		fetchesRanges: cfg.FetchOn(), rangeSources: published_ranges.Sources, fetchRangesEvery: 24 * time.Hour, rangesClient: published_ranges.NewHTTPClient(30 * time.Second)}
	setIndex := map[string]int{}
	shippedRanges := &addressRanges{}
	for i := range catalogue.Ranges {
		set, err := newAddressRangeSet(&catalogue.Ranges[i], "release")
		if err != nil {
			return nil, err
		}
		setIndex[catalogue.Ranges[i].ID] = i
		shippedRanges.sets = append(shippedRanges.sets, set)
	}
	state.ranges.CompareAndSwap(nil, shippedRanges) // fetched ones are newer
	detector.categoryOf = make([]uint8, len(catalogue.Bots)+1)
	detector.rangeSetOf = make([]int16, len(catalogue.Bots)+1)
	detector.dnsSuffixesOf = make([][]string, len(catalogue.Bots)+1)
	detector.rangeSetOf[0] = -1
	for i := range catalogue.Bots {
		bot := &catalogue.Bots[i]
		id := i + 1
		category := indexOf(cm.BotCategories, bot.Category)
		if category < 0 {
			return nil, fmt.Errorf("bot %s: category %s", bot.ID, bot.Category)
		}
		detector.categoryOf[id] = uint8(category)
		detector.rangeSetOf[id] = -1
		if x, ok := setIndex[bot.Verify.Ranges]; ok && bot.Verify.Ranges != "" {
			detector.rangeSetOf[id] = int16(x)
		}
		for _, x := range bot.Verify.RDNSSuffixes {
			detector.dnsSuffixesOf[id] = append(detector.dnsSuffixesOf[id], strings.Map(lowerASCII, x))
		}
		detector.idOf[bot.ID] = uint16(id)
	}
	if detector.verifyWith.FCrDNS {
		detector.reverseDNS = state.names
	}
	return detector, nil
}

func parseShippedCatalogue() (*bots.Catalogue, error) {
	catalogue, err := bots.Parse(shippedCatalogueJSON)
	if err != nil {
		return nil, fmt.Errorf("bot catalogue: %w", err)
	}
	return catalogue, nil
}

var (
	sharedBotDetectorOnce sync.Once
	sharedBotDetector     *BotDetector
)

// SharedBotDetector has the shipped catalogue with the ranges on. It never opens a
// connection, unlike one of the default config. The ids of bots are the same as in every
// other one with the shipped catalogue. It panics if that catalogue does not load, which
// the tests of this package catch.
func SharedBotDetector() *BotDetector {
	sharedBotDetectorOnce.Do(func() {
		off := false
		detector, err := NewBotDetector(config.BotsConfig{RangesFetch: &off}, time.Now)
		if err != nil {
			panic(err)
		}
		sharedBotDetector = detector
	})
	return sharedBotDetector
}

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

// VerificationName returns the name of a result of Verify in the contract, "" for
// VerificationNone.
func VerificationName(v uint8) string {
	if v == VerificationNone || int(v) > len(bots.Verifications) {
		return ""
	}
	return bots.Verifications[v-1]
}

// Start runs what is switched on until ctx ends or Close: the lookup of names
// (bots.verify.fcrdns) and the daily fetch of ranges (bots.ranges_fetch). With both off it
// starts nothing.
func (d *BotDetector) Start(ctx context.Context) {
	d.startLock.Lock()
	defer d.startLock.Unlock()
	if d.cancel != nil || (d.reverseDNS == nil && !d.fetchesRanges) {
		return
	}
	ctx, d.cancel = context.WithCancel(ctx)
	if d.reverseDNS != nil {
		d.running.Add(1)
		go func() { defer d.running.Done(); d.reverseDNS.run(ctx) }()
	}
	if d.fetchesRanges {
		d.running.Add(1)
		go func() {
			defer d.running.Done()
			d.state.fetchRanges.run(ctx, d.fetchRangesEvery, func(ctx context.Context) { _ = d.fetchRanges(ctx) })
		}()
	}
}

// Close stops what Start started and waits for it.
func (d *BotDetector) Close() {
	d.startLock.Lock()
	c := d.cancel
	d.startLock.Unlock()
	if c != nil {
		c()
	}
	d.running.Wait()
}

// MatchUA returns the bot a user agent names (0: none) and its category as an index into
// contract/monitoring BotCategories: that of the bot, otherwise likely_automated or
// likely_browser, as contract/bots Match says.
func (d *BotDetector) MatchUA(userAgent string) (id uint16, category int) {
	return d.knownUserAgents.get(userAgent, d.matchWithoutCache)
}

func (d *BotDetector) matchWithoutCache(userAgent string) (id uint16, category int) {
	var buf [bots.MaxUABytes]byte
	n := copy(buf[:], userAgent)
	lowerCase := buf[:n]
	for i, c := range lowerCase {
		if c >= 'A' && c <= 'Z' {
			lowerCase[i] = c + 'a' - 'A'
		}
	}
	return d.matchLowerCase(lowerCase)
}

// matchLowerCase takes a user agent that is already cut to its first 512 bytes and in
// lower case (ASCII).
func (d *BotDetector) matchLowerCase(userAgent []byte) (id uint16, category int) {
	if len(userAgent) > bots.MaxUABytes {
		userAgent = userAgent[:bots.MaxUABytes]
	}
	id, automated := d.userAgentMatcher.scan(userAgent)
	switch {
	case id != 0:
		return id, int(d.categoryOf[id])
	case len(userAgent) == 0 || !bytes.HasPrefix(userAgent, mozillaPrefix) || automated:
		return 0, categoryLikelyAutomated
	}
	return 0, categoryLikelyBrowser
}

// Verify checks the address of a client whose user agent names the bot id, as contract/bots
// VerifyAddr does. With FCrDNS on, only a stored name counts; a missing one is queued for
// the background worker, and until then the ranges decide.
func (d *BotDetector) Verify(id uint16, client netip.Addr) uint8 {
	if id == 0 || int(id) >= len(d.categoryOf) {
		return VerificationNone
	}
	client = client.Unmap()
	byName := 0 // 1 match, 2 no match
	if d.reverseDNS != nil && len(d.dnsSuffixesOf[id]) > 0 && client.IsValid() {
		byName = d.reverseDNS.checkNames(client, d.dnsSuffixesOf[id])
	}
	byRange := 0 // 1 in, 2 out, 3 stale
	if set := d.rangeSetOf[id]; d.verifyWith.Ranges && set >= 0 {
		ranges := &d.state.ranges.Load().sets[set]
		switch {
		case d.now().Sub(ranges.fetchedAt) > bots.StaleAfter:
			byRange = 3
		case ranges.contains(client):
			byRange = 1
		default:
			byRange = 2
		}
	}
	switch {
	case byName == 1 || byRange == 1:
		return VerificationVerified
	case byName == 2 || byRange == 2:
		return VerificationMismatch
	case byRange == 3:
		return VerificationUnknownStale
	}
	return VerificationClaimed
}

// Bot returns nil for 0 or an unknown id.
func (d *BotDetector) Bot(id uint16) *bots.Bot {
	if id == 0 || int(id) > len(d.catalogue.Bots) {
		return nil
	}
	return &d.catalogue.Bots[id-1]
}

// ID returns the id of the bot with a name in the catalogue, 0 for an unknown one.
func (d *BotDetector) ID(botID string) uint16 { return d.idOf[botID] }

// Category returns an index into contract/monitoring BotCategories, -1 for 0 or an unknown id.
func (d *BotDetector) Category(id uint16) int {
	if id == 0 || int(id) >= len(d.categoryOf) {
		return -1
	}
	return int(d.categoryOf[id])
}

// NumBots: the ids of the bots are 1 to NumBots.
func (d *BotDetector) NumBots() int { return len(d.catalogue.Bots) }

func (d *BotDetector) CatalogueVersion() string { return d.catalogue.Version }

// Catalogue is for reading only.
func (d *BotDetector) Catalogue() *bots.Catalogue { return d.catalogue }

// Ranges describes the address ranges in use now.
func (d *BotDetector) Ranges() []requests.RangeInfo {
	now := d.now()
	ranges := d.state.ranges.Load()
	out := make([]requests.RangeInfo, 0, len(ranges.sets))
	for i := range ranges.sets {
		out = append(out, ranges.sets[i].info(now))
	}
	return out
}

// Settings are the switches as they are in force.
func (d *BotDetector) Settings() requests.VerificationSettings {
	return requests.VerificationSettings{Ranges: d.verifyWith.Ranges, FCrDNS: d.verifyWith.FCrDNS, RangesFetch: d.fetchesRanges}
}

// fetchRanges downloads the lists the shipped ranges were made from (published_ranges) and
// puts those in force that pass the check of the contract. A list that fails keeps its last
// good ranges. It returns the first error, and the other lists still count.
//
// Nothing is written to disk: a reload keeps the fetched ranges (BotsState), a restart
// begins with the shipped ones again.
func (d *BotDetector) fetchRanges(ctx context.Context) error {
	now := d.now().UTC()
	current := d.state.ranges.Load()
	// The check of the contract needs a complete catalogue, so this works on a copy.
	catalogue := *d.catalogue
	catalogue.Ranges = append([]bots.RangeSet(nil), d.catalogue.Ranges...)
	for i := range catalogue.Ranges {
		set := &current.sets[i]
		catalogue.Ranges[i].FetchedAt = msg.FormatTime(set.fetchedAt)
	}
	fetched := map[int]bool{}
	var firstError error
	for i := range catalogue.Ranges {
		source, ok := d.rangeSourceOf(catalogue.Ranges[i].ID)
		if !ok {
			continue
		}
		prefixes, err := published_ranges.Fetch(ctx, d.rangesClient, source, rangesUserAgent)
		if err != nil {
			if firstError == nil {
				firstError = err
			}
			continue
		}
		catalogue.Ranges[i].Prefixes = prefixes
		catalogue.Ranges[i].FetchedAt = msg.FormatTime(now)
		fetched[i] = true
	}
	if len(fetched) == 0 {
		return firstError
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(&catalogue); err != nil {
		return err
	}
	if _, err := bots.Parse(buf.Bytes()); err != nil {
		return fmt.Errorf("fetched ranges fail the contract check: %w", err)
	}
	next := &addressRanges{sets: append([]addressRangeSet(nil), current.sets...)}
	for i := range fetched {
		set, err := newAddressRangeSet(&catalogue.Ranges[i], "fetch")
		if err != nil {
			return err
		}
		next.sets[i] = set
	}
	d.state.ranges.Store(next)
	return firstError
}

func (d *BotDetector) rangeSourceOf(id string) (published_ranges.Source, bool) {
	for _, s := range d.rangeSources {
		if s.ID == id {
			return s, true
		}
	}
	return published_ranges.Source{}, false
}

var _ bots_contract.BotMatcher = (*BotDetector)(nil)

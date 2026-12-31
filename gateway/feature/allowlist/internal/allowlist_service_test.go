package internal

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
)

// blocks are the running blocks of an owner of them.
type blocks struct {
	mu      sync.Mutex
	running map[netip.Addr]bool
}

func (*blocks) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (*blocks) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (*blocks) Start()                       {}
func (*blocks) Stop()                        {}

func (b *blocks) EndBlocks(own func(netip.Addr) bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ip := range b.running {
		if own(ip) {
			delete(b.running, ip)
		}
	}
}

// testCore is what a gateway gives the module, and the database of its storage.
type testCore struct {
	modules.SchildCore
	Store *store.Store
}

func newCore(t *testing.T) testCore {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return testCore{Store: st, SchildCore: modules.SchildCore{Log: slog.New(slog.DiscardHandler), Started: time.Now()}}
}

// newService is the module of a config after Load.
func newService(t *testing.T, cfg config.AllowlistConfig, core testCore, state *AllowlistState, others ...modules.SchildService) *AllowlistService {
	t.Helper()
	s := NewAllowlistService(cfg, core.SchildCore, state)
	if err := test_config.Load(t, s, append(others, test_config.Storage(core.Store))...); err != nil {
		t.Fatal(err)
	}
	return s
}

func listed(l allowlist.Allowlist, ip, website string) bool {
	return !l.Lookup(netip.MustParseAddr(ip), website, time.Now()).Level.IsZero()
}

func addStored(t *testing.T, st *store.Store, ip string) {
	t.Helper()
	e := &store.AllowEntry{IP: ip, Label: "test", Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}
	if err := st.AddAllow(t.Context(), e); err != nil {
		t.Fatal(err)
	}
}

// An entry that is stored while a reload reads the entries has to reach
// the matcher with the next look of the loop "allowlist-reload". The
// reload used to read the version after the entries: it then held the
// version of the new entry without the entry, and the loop saw no change.
func TestAllowEntryStoredDuringAReloadIsLoaded(t *testing.T) {
	core := newCore(t)
	s := newService(t, config.AllowlistConfig{}, core, NewAllowlistState())
	ctx := t.Context()
	addStored(t, core.Store, "203.0.113.66")
	old := entriesRead
	entriesRead = func() { entriesRead = old; addStored(t, core.Store, "203.0.113.67") }
	t.Cleanup(func() { entriesRead = old })
	if err := s.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if !listed(s, "203.0.113.66", "") {
		t.Fatal("the entry stored before the reload is not in the matcher")
	}
	// What the loop does at its next look.
	if v := core.Store.AllowVersion(ctx); v != s.loadedVersion.Load() {
		if err := s.Reload(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !listed(s, "203.0.113.67", "") {
		t.Fatal("the entry stored during the reload never reached the matcher")
	}
}

// A reload of the config makes a new AllowlistService on the same list. Nothing changes
// before it starts, a resolved name keeps its addresses when it cannot be
// resolved now, and a change through the old instance counts for the new one.
func TestReloadOfTheConfig(t *testing.T) {
	const home = "198.51.100.99"
	host := config.EntryConfig{Address: "home.dyndns.example", Label: "home", Level: allow.NoBlock}
	cfg := config.AllowlistConfig{Entries: []config.EntryConfig{host, {Address: "192.0.2.10", Label: "admin", Level: allow.NoBlock}}}
	core := newCore(t)
	l := NewAllowlistState()
	first := newService(t, cfg, core, l)
	if !listed(l, "192.0.2.10", "") {
		t.Fatal("the entries are not in force before the start")
	}
	var mu sync.Mutex
	fails := false
	l.resolveHost = func(context.Context, string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		if fails {
			return nil, errors.New("no answer")
		}
		return []netip.Addr{netip.MustParseAddr(home)}, nil
	}
	first.Start()
	if !listed(first, home, "") {
		t.Fatal("the gateway goes on before the names are resolved")
	}
	mu.Lock()
	fails = true
	mu.Unlock()

	next := config.AllowlistConfig{Entries: []config.EntryConfig{host, {Address: "192.0.2.77", Label: "admin", Level: allow.NoBlock}}}
	second := newService(t, next, core, l)
	if !listed(second, "192.0.2.10", "") || listed(second, "192.0.2.77", "") {
		t.Fatal("a config that does not run yet changed the list")
	}
	second.Start()
	defer second.Stop()
	first.Stop()
	if listed(second, "192.0.2.10", "") || !listed(second, "192.0.2.77", "") {
		t.Error("the entries of the new config are not in force")
	}
	if !listed(second, home, "") {
		t.Error("the reload lost the addresses of a name")
	}
	if _, err := first.AddToWebsite(t.Context(), WebsiteAllowlistEntry{Website: "shop.example", IP: "203.0.113.5", Label: "office"}); err != nil {
		t.Fatal(err)
	}
	if !listed(second, "203.0.113.5", "shop.example") || listed(second, "203.0.113.5", "") {
		t.Error("a change through the old instance does not count for its website in the new one")
	}
	if listed(second, "192.0.2.10", "") || !listed(second, "192.0.2.77", "") {
		t.Error("a change through the old instance brought back the entries of the config before")
	}
}

// Entries that cannot be read leave the list as it is, and the loop reads them
// again.
func TestReloadThatCannotRead(t *testing.T) {
	cfg := config.AllowlistConfig{Entries: []config.EntryConfig{{Address: "192.0.2.10", Label: "admin", Level: allow.NoBlock}}}
	core := newCore(t)
	l := newService(t, cfg, core, NewAllowlistState()).AllowlistState
	s := newService(t, cfg, core, l)
	if _, err := s.AddToWebsite(t.Context(), WebsiteAllowlistEntry{Website: "shop.example", IP: "203.0.113.5", Label: "office"}); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Reload(ended); err == nil {
		t.Error("a reload whose context has ended reports no error")
	}
	if !listed(s, "203.0.113.5", "shop.example") {
		t.Error("a reload whose context has ended lost the entries of a website")
	}
	s = newService(t, cfg, core, l)
	core.Store.Close()
	s.Start()
	defer s.Stop()
	if !listed(s, "192.0.2.10", "") || s.loadedVersion.Load() != -1 {
		t.Errorf("listed %v, version %d after a start that cannot read", listed(s, "192.0.2.10", ""), s.loadedVersion.Load())
	}
	if err := test_config.Load(t, NewAllowlistService(cfg, core.SchildCore, NewAllowlistState()), test_config.Storage(core.Store)); err == nil {
		t.Error("a gateway starts without its allowlist")
	}
}

// A list that cannot be read is not an empty one: the entry added next would
// replace all others.
func TestUnreadableWebsiteEntriesAreAnError(t *testing.T) {
	core := newCore(t)
	s := newService(t, config.AllowlistConfig{}, core, NewAllowlistState())
	if list, err := s.readWebsiteEntries(t.Context()); err != nil || len(list) != 0 {
		t.Fatalf("nothing stored: %v %v", list, err)
	}
	if err := core.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readWebsiteEntries(t.Context()); err == nil {
		t.Error("a database that cannot be read gives an empty list")
	}
}

// The allowlist wins over a running block: of the operator's addresses, not of
// those of a website.
func TestReloadEndsBlocks(t *testing.T) {
	own, ofWebsite, other := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.3")
	core := newCore(t)
	b := &blocks{running: map[netip.Addr]bool{own: true, ofWebsite: true, other: true}}
	s := newService(t, config.AllowlistConfig{}, core, NewAllowlistState(), b)
	addStored(t, core.Store, own.String())
	if _, err := s.AddToWebsite(t.Context(), WebsiteAllowlistEntry{Website: "shop.example", IP: ofWebsite.String(), Label: "office"}); err != nil {
		t.Fatal(err)
	}
	if b.running[own] || !b.running[ofWebsite] || !b.running[other] {
		t.Fatalf("blocks after the reload: %v", b.running)
	}
}

// At a reload of the config the old and the new instance may resolve names at
// once: neither loses what the other found, nor entries set meanwhile.
func TestRefreshDNSAddsToTheList(t *testing.T) {
	l := NewAllowlistState()
	a := store.AllowEntry{ID: "a", Host: "a.example", Label: "a", Level: allow.NoBlock}
	b := store.AllowEntry{ID: "b", Host: "b.example", Label: "b", Level: allow.NoBlock}
	l.ReplaceEntries([]store.AllowEntry{a})
	inner := false
	l.resolveHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "b.example" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.2")}, nil
		}
		if !inner {
			inner = true
			l.ReplaceEntries([]store.AllowEntry{a, b})
			l.refreshDNS(ctx)
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
	}
	l.refreshDNS(t.Context())
	l.ReplaceEntries([]store.AllowEntry{a, b})
	if !listed(l, "198.51.100.1", "") || !listed(l, "198.51.100.2", "") {
		t.Fatalf("resolved addresses lost: %+v", l.current.Load().entries)
	}
}

// The gate asks for every request.
func TestLookupDoesNotAllocate(t *testing.T) {
	l := NewAllowlistState()
	l.ReplaceEntries([]store.AllowEntry{
		{ID: "a", IP: "192.0.2.10", Label: "admin", Level: allow.NoBlock, Expires: allow.Never},
		{ID: "b", Website: "shop.example", CIDR: "203.0.113.0/24", Label: "office", Level: allow.NoBlock, Expires: allow.Never},
	})
	var asked allowlist.Allowlist = l
	ip, now := netip.MustParseAddr("203.0.113.9"), time.Now()
	if n := testing.AllocsPerRun(1000, func() { asked.Lookup(ip, "shop.example", now) }); n != 0 {
		t.Fatalf("%v allocations per request", n)
	}
	if own := asked.Lookup(ip, "shop.example", now); own != (allowlist.OwnAddress{Level: allow.NoBlock, OfWebsite: true}) {
		t.Fatalf("%+v", own)
	}
}

func TestUpdateEntryReloadsMatcherAndEndsBlocks(t *testing.T) {
	core := newCore(t)
	newIP := netip.MustParseAddr("198.51.100.42")
	b := &blocks{running: map[netip.Addr]bool{newIP: true}}
	s := newService(t, config.AllowlistConfig{
		Entries: []config.EntryConfig{{Address: "192.0.2.10", Label: "cfg", Level: allow.NoBlock}},
	}, core, NewAllowlistState(), b)
	ctx := t.Context()

	orig := &store.AllowEntry{
		IP: "203.0.113.10", Label: "Office", Level: allow.NoBlock,
		Expires: allow.Never, CreatedAt: time.Now().UTC().Truncate(time.Millisecond), Source: author.CLI,
	}
	if err := s.AddEntry(ctx, orig); err != nil {
		t.Fatal(err)
	}

	// Config entry and missing entry are refused.
	if _, _, err := s.UpdateEntry(ctx, "cfg-1", func(e store.AllowEntry, _ time.Time) (*store.AllowEntry, map[string]string) {
		return &e, nil
	}); !errors.Is(err, errEntryOfConfig) {
		t.Fatalf("config entry update: got %v, want errEntryOfConfig", err)
	}
	if _, _, err := s.UpdateEntry(ctx, "al_doesnotexist", func(e store.AllowEntry, _ time.Time) (*store.AllowEntry, map[string]string) {
		return &e, nil
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing entry update: got %v, want ErrNotFound", err)
	}

	// Validation error rolls back and leaves the entry untouched.
	if _, errs, err := s.UpdateEntry(ctx, orig.ID, func(_ store.AllowEntry, _ time.Time) (*store.AllowEntry, map[string]string) {
		return nil, map[string]string{"cidr": "too broad"}
	}); err != nil || errs["cidr"] == "" {
		t.Fatalf("validation error: errs=%v err=%v", errs, err)
	}
	if !listed(s, "203.0.113.10", "") {
		t.Fatal("original IP disappeared after refused update")
	}

	// Valid update switches IP -> CIDR, upgrades level + quiet, reloads matcher, ends block on newIP.
	updated, errs, err := s.UpdateEntry(ctx, orig.ID, func(_ store.AllowEntry, now time.Time) (*store.AllowEntry, map[string]string) {
		return RequestedAllowlistEntry{
			CIDR: "198.51.100.0/24", Label: "Monitoring", Level: allow.BypassWAF, Quiet: true, TTL: allow.SevenDays,
		}.Validate(now)
	})
	if err != nil || len(errs) > 0 {
		t.Fatalf("UpdateEntry failed: errs=%v err=%v", errs, err)
	}
	if updated.ID != orig.ID || !updated.CreatedAt.Equal(orig.CreatedAt) || updated.Source != author.CLI {
		t.Fatalf("immutable metadata changed: %+v vs %+v", updated, orig)
	}
	if listed(s, "203.0.113.10", "") {
		t.Fatal("old IP still matches after update")
	}
	own := s.Lookup(newIP, "", time.Now())
	if own.Level != allow.BypassWAF || !own.Quiet {
		t.Fatalf("new CIDR lookup = %+v, want bypass_waf + quiet", own)
	}
	if b.running[newIP] {
		t.Fatal("running block for updated CIDR was not ended on reload")
	}
}

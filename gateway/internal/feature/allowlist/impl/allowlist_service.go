package impl

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
)

// AllowlistService is the allowlist of one config:
//
//   - NewAllowlistService changes nothing: the config can still be refused
//   - Start puts the entries of the config in force, and looks for changes from then on
//   - Stop ends that. AllowlistState still answers requests on their way
type AllowlistService struct {
	*AllowlistState

	// dependencies
	cfg  config.AllowlistConfig
	core modules.SchildCore
	// isFirstConfig: no config ran before this one, so the state was just loaded and
	// no name is resolved.
	isFirstConfig bool

	// state
	stopLoops []func()
}

const (
	lookForChangesEvery = 2 * time.Second // in schild.db, by another process (`schild allow`)
	resolveHostsEvery   = 5 * time.Minute
)

// entriesRead runs in Reload after the entries are read. Only tests set it.
var entriesRead = func() {}

func NewAllowlistService(cfg config.AllowlistConfig, core modules.SchildCore, state *AllowlistState, isFirstConfig bool) *AllowlistService {
	return &AllowlistService{AllowlistState: state, cfg: cfg, core: core, isFirstConfig: isFirstConfig}
}

// LoadAllowlistState returns the state of a gateway that starts, with its entries.
func LoadAllowlistState(ctx context.Context, cfg config.AllowlistConfig, core modules.SchildCore) (*AllowlistState, error) {
	state := NewAllowlistState()
	state.useConfig(cfg)
	return state, NewAllowlistService(cfg, core, state, true).Reload(ctx)
}

func (s *AllowlistService) Start() {
	if !s.isFirstConfig {
		s.useConfig(s.cfg)
		if err := s.Reload(context.Background()); err != nil {
			// The entries before stay in force. No version is stored under -1, so
			// the loop allowlist-reload reads them again.
			s.loadedVersion.Store(-1)
			s.core.Log.Error("allowlist not read after the reload, schild tries again", "err", err)
		}
	}
	s.stopLoops = append(s.stopLoops,
		s.core.Loop("allowlist-reload", func(ctx context.Context) {
			callEvery(ctx, lookForChangesEvery, func() {
				if s.core.Store.AllowVersion(ctx) != s.loadedVersion.Load() {
					_ = s.Reload(ctx)
				}
			})
		}),
		s.core.Loop("allowlist-dns", func(ctx context.Context) {
			if !s.isFirstConfig {
				// The interval begins anew with every config, and the config may
				// name new hosts.
				s.refreshDNS(ctx)
			}
			callEvery(ctx, resolveHostsEvery, func() { s.refreshDNS(ctx) })
		}))
	if s.isFirstConfig {
		// Before the gateway goes on: the operator may come from such a name.
		s.refreshDNS(context.Background())
	}
}

func (s *AllowlistService) Stop() {
	for _, stop := range s.stopLoops {
		stop()
	}
	s.stopLoops = nil
}

// Reload puts the entries in the config and schild.db in force, and ends the
// running blocks of the operator's own addresses: the allowlist always wins,
// also over a kept 7-day block.
//
// The version is read before the entries. An entry that is stored while
// the entries are read then has a version the list does not hold, and the
// loop "allowlist-reload" loads again. Read after them, the version covered an
// entry the list never got, and nothing loaded it until the next change. One
// reload runs at a time, so older entries cannot be set over newer ones.
func (s *AllowlistService) Reload(ctx context.Context) error {
	s.reloadLock.Lock()
	defer s.reloadLock.Unlock()
	version := s.core.Store.AllowVersion(ctx)
	var entries []store.AllowEntry
	for i, e := range s.entriesOfConfig {
		entries = append(entries, store.AllowEntry{ID: fmt.Sprintf("cfg-%d", i+1), IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
			Level: e.Level, Expires: e.Expires, CreatedAt: s.core.Started, Source: "config"})
	}
	stored, err := s.core.Store.ListAllow(ctx)
	if err != nil {
		return err
	}
	entries = append(entries, stored...)
	entries = append(entries, s.unexpiredWebsiteEntries(ctx)...)
	if err := ctx.Err(); err != nil {
		return err // the end of ctx may have cut the entries short
	}
	entriesRead()
	for _, err := range s.ReplaceEntries(entries) {
		s.core.Log.Warn("allowlist entry skipped", "err", err)
	}
	s.loadedVersion.Store(version)
	now := time.Now()
	for _, m := range modules.All[behaviour.EndsBlocks](s.core) {
		m.EndBlocksOf(func(ip netip.Addr) bool {
			level, _ := s.Allowed(ip, "", now)
			return level != ""
		})
	}
	return nil
}

// NewEntry checks an address another module wants to add, and returns the entry to
// store. It stores nothing.
func (s *AllowlistService) NewEntry(ip netip.Addr, label, ttl string, now time.Time) (*store.AllowEntry, bool) {
	e, errs := allowlist.ValidateAllowlistEntry(allowlist.RequestedAllowlistEntry{IP: ip.String(), Label: label, Level: allowlist.AllowNoBlock, TTL: ttl}, now)
	return e, len(errs) == 0
}

func callEvery(ctx context.Context, interval time.Duration, f func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f()
		}
	}
}

var (
	_ modules.SchildService    = (*AllowlistService)(nil)
	_ allowlist.EditsAllowlist = (*AllowlistService)(nil)
)

package allowlist

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

const (
	// lookEvery is how often the service asks schild.db for changes another
	// process made (`schild allow`).
	lookEvery = 2 * time.Second
	// resolveEvery is how often the DynDNS names are resolved again.
	resolveEvery = 5 * time.Minute
)

// Service is the allowlist in one config: it fills AllowlistState from schild.yaml and
// schild.db, and changes the entries in schild.db.
type Service struct {
	*AllowlistState
	core modules.SchildCore
	// first: no config ran before this one, so the state was just loaded and no
	// name is resolved.
	first bool
	stops []func()
}

// Load returns the list of a gateway that starts, with its entries.
func Load(ctx context.Context, core modules.SchildCore) (*AllowlistState, error) {
	l := New()
	return l, NewService(core, l, true).Reload(ctx)
}

// NewService returns the allowlist of a config on the list of the gateway. It
// leaves the list as it is: the config may still be refused.
func NewService(core modules.SchildCore, l *AllowlistState, first bool) *Service {
	return &Service{AllowlistState: l, core: core, first: first}
}

// Start puts the entries of the config in force and starts to look for
// changes.
func (s *Service) Start() {
	if !s.first {
		if err := s.Reload(context.Background()); err != nil {
			// The entries before stay in force. No version is stored under -1, so
			// the loop allowlist-reload reads them again.
			s.version.Store(-1)
			s.core.Log.Error("allowlist not read after the reload, schild tries again", "err", err)
		}
	}
	s.stops = append(s.stops,
		s.core.Loop("allowlist-reload", func(ctx context.Context) {
			every(ctx, lookEvery, func() {
				if s.core.Store.AllowVersion(ctx) != s.version.Load() {
					_ = s.Reload(ctx)
				}
			})
		}),
		s.core.Loop("allowlist-dns", func(ctx context.Context) {
			if !s.first {
				// The interval begins anew with every config, and the config may
				// name new hosts.
				s.RefreshDNS(ctx)
			}
			every(ctx, resolveEvery, func() { s.RefreshDNS(ctx) })
		}))
	if s.first {
		// Before the gateway goes on: the operator may come from such a name.
		s.RefreshDNS(context.Background())
	}
}

// Stop ends the look for changes.
func (s *Service) Stop() {
	for _, stop := range s.stops {
		stop()
	}
	s.stops = nil
}

func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}

// entriesRead runs in Reload after the entries are read (a variable for
// tests).
var entriesRead = func() {}

// Reload puts the entries in schild.yaml and schild.db in force, and ends the
// running blocks of the operator's own addresses: the allowlist always wins,
// also over a kept 7-day block.
//
// The version is read before the entries. An entry that is stored while
// the entries are read then has a version the list does not hold, and the
// loop "allowlist-reload" loads again. Read after them, the version covered an
// entry the list never got, and nothing loaded it until the next change. One
// reload runs at a time, so older entries cannot be set over newer ones.
func (s *Service) Reload(ctx context.Context) error {
	s.reload.Lock()
	defer s.reload.Unlock()
	version := s.core.Store.AllowVersion(ctx)
	var entries []store.AllowEntry
	for i, e := range s.core.Config().Allowlist {
		entries = append(entries, store.AllowEntry{ID: fmt.Sprintf("cfg-%d", i+1), IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
			Level: e.Level, Expires: e.Expires, CreatedAt: s.core.Started, Source: "config"})
	}
	stored, err := s.core.Store.ListAllow(ctx)
	if err != nil {
		return err
	}
	entries = append(entries, stored...)
	entries = append(entries, s.websiteEntries(ctx)...)
	if err := ctx.Err(); err != nil {
		return err // the end of ctx may have cut the entries short
	}
	entriesRead()
	for _, err := range s.Set(entries) {
		s.core.Log.Warn("allowlist entry skipped", "err", err)
	}
	s.version.Store(version)
	now := time.Now()
	for _, m := range modules.All[modules.EndsBlocks](s.core) {
		m.EndBlocksOf(func(ip netip.Addr) bool {
			level, _ := s.Allowed(ip, "", now)
			return level != ""
		})
	}
	return nil
}

// NewEntry checks an address another module wants to add, and returns the entry to
// store. It stores nothing.
func (s *Service) NewEntry(ip netip.Addr, label, ttl string, now time.Time) (*store.AllowEntry, bool) {
	e, errs := Validate(Input{IP: ip.String(), Label: label, Level: modules.AllowNoBlock, TTL: ttl}, now)
	return e, len(errs) == 0
}

var _ modules.EditsAllowlist = (*Service)(nil)

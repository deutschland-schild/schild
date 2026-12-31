package internal

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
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
	// endsBlocks are of Connect: the allowlist wins over their blocks.
	endsBlocks []behaviour.EndsBlocks
	store      *store.Store       // of Connect
	audit      audit_log.AuditLog // of Connect

	// state
	// isFirstConfig: no config ran before this one, so Load has just read the state and no
	// name is resolved.
	isFirstConfig bool
	loops         background_loops.BackgroundLoops
}

const (
	lookForChangesEvery = 2 * time.Second // in schild.db, by another process (`schild allow`)
	resolveHostsEvery   = 5 * time.Minute
)

// configEntryPrefix begins the id of an entry of the config.
const configEntryPrefix = "cfg-"

// entriesRead runs in Reload after the entries are read. Only tests set it.
var entriesRead = func() {}

func NewAllowlistService(cfg config.AllowlistConfig, core modules.SchildCore, state *AllowlistState) *AllowlistService {
	return &AllowlistService{AllowlistState: state, cfg: cfg, core: core, loops: background_loops.BackgroundLoops{Log: core.Log}}
}

func (s *AllowlistService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	s.store = found.Database()
	s.endsBlocks = builtModules.FindAll[behaviour.EndsBlocks]()
	s.audit, err = builtModules.FindOrAbsent(audit_log.NoAuditLog(s.store))
	return err
}

// Load puts the entries of a gateway that starts in force. At a reload the entries before
// stay until Start.
func (s *AllowlistService) Load(ctx context.Context) error {
	if s.loaded {
		return nil
	}
	s.useConfig(s.cfg)
	if err := s.Reload(ctx); err != nil {
		return err
	}
	s.loaded, s.isFirstConfig = true, true
	return nil
}

func (*AllowlistService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*AllowlistService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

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
	s.loops.Start(context.Background(), "allowlist-reload", func(ctx context.Context) {
		callEvery(ctx, lookForChangesEvery, func() {
			if s.store.AllowVersion(ctx) != s.loadedVersion.Load() {
				_ = s.Reload(ctx)
			}
		})
	})
	s.loops.Start(context.Background(), "allowlist-dns", func(ctx context.Context) {
		if !s.isFirstConfig {
			// The interval begins anew with every config, and the config may
			// name new hosts.
			s.refreshDNS(ctx)
		}
		callEvery(ctx, resolveHostsEvery, func() { s.refreshDNS(ctx) })
	})
	if s.isFirstConfig {
		// Before the gateway goes on: the operator may come from such a name.
		s.refreshDNS(context.Background())
	}
}

func (s *AllowlistService) Stop() { s.loops.Stop() }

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
	version := s.store.AllowVersion(ctx)
	var entries []store.AllowEntry
	for i, e := range s.entriesOfConfig {
		ip, cidr, host := e.Parts()
		entries = append(entries, store.AllowEntry{ID: fmt.Sprintf("%s%d", configEntryPrefix, i+1), IP: ip, CIDR: cidr, Host: host, Label: e.Label,
			Level: e.Level, Quiet: e.Quiet, Expires: e.Expires, CreatedAt: s.core.Started, Source: author.Config})
	}
	stored, err := s.store.ListAllow(ctx)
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
	for _, m := range s.endsBlocks {
		m.EndBlocks(func(ip netip.Addr) bool {
			return !s.Lookup(ip, "", now).Level.IsZero()
		})
	}
	return nil
}

// NewEntry checks an address another module wants to add, and returns the entry to
// store. It stores nothing.
func (s *AllowlistService) NewEntry(ip netip.Addr, label string, ttl allow.TTL, now time.Time) (*store.AllowEntry, bool) {
	e, errs := RequestedAllowlistEntry{IP: ip.String(), Label: label, Level: allow.NoBlock, TTL: ttl}.Validate(now)
	return e, len(errs) == 0
}

// errEntryOfConfig: the entry stands in the config, and only a change there removes it.
var errEntryOfConfig = errors.New("the entry stands in the config")

// errInvalidAllowlistEntry rolls back an UpdateEntry transaction when prepare reports field errors.
var errInvalidAllowlistEntry = errors.New("invalid allowlist entry")

// AddEntry stores an entry that RequestedAllowlistEntry.Validate returned, gives it its id and puts
// it in force. The entry and its audit entry are one transaction.
func (s *AllowlistService) AddEntry(ctx context.Context, e *store.AllowEntry) error {
	err := s.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		if err := s.store.AddAllow(ctx, e); err != nil {
			return err
		}
		if origin, ok := audit_log.OriginOf(ctx); ok {
			entry := origin.Entry("allowlist.add")
			entry.Subject, entry.After = e.ID, e.AuditState()
			rec.Add(entry)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.reloadAfterChange(ctx)
	return nil
}

// UpdateEntry updates a stored entry in place, preserving its id, created_at and source, and puts
// the updated list in force. The change and its audit entry are one transaction. Returns
// errEntryOfConfig for an entry of the config and store.ErrNotFound when no entry has this id.
func (s *AllowlistService) UpdateEntry(ctx context.Context, id string, prepare func(existing store.AllowEntry, now time.Time) (*store.AllowEntry, map[string]string)) (*store.AllowEntry, map[string]string, error) {
	if strings.HasPrefix(id, configEntryPrefix) {
		return nil, nil, errEntryOfConfig
	}
	var (
		updated   *store.AllowEntry
		fieldErrs map[string]string
	)
	err := s.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		old, err := s.store.GetAllow(ctx, id)
		if err != nil {
			return err
		}
		if old.Source == author.Config {
			return errEntryOfConfig
		}
		next, errs := prepare(*old, time.Now().UTC())
		if len(errs) > 0 {
			fieldErrs = errs
			return errInvalidAllowlistEntry
		}
		next.ID = old.ID
		next.CreatedAt = old.CreatedAt
		next.Source = old.Source
		if err := s.store.UpdateAllow(ctx, next); err != nil {
			return err
		}
		if origin, ok := audit_log.OriginOf(ctx); ok {
			entry := origin.Entry("allowlist.update")
			entry.Subject, entry.Before, entry.After = next.ID, old.AuditState(), next.AuditState()
			entry.IfChanged = true
			rec.Add(entry)
		}
		updated = next
		return nil
	})
	if errors.Is(err, errInvalidAllowlistEntry) {
		return nil, fieldErrs, nil
	}
	if err != nil {
		return nil, nil, err
	}
	s.reloadAfterChange(ctx)
	return updated, nil, nil
}

// RemoveEntry returns errEntryOfConfig for an entry of the config, and store.ErrNotFound when
// there is none with this id.
func (s *AllowlistService) RemoveEntry(ctx context.Context, id string) error {
	if strings.HasPrefix(id, configEntryPrefix) {
		return errEntryOfConfig
	}
	err := s.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		old, err := s.store.GetAllow(ctx, id)
		if err != nil {
			return err
		}
		if err := s.store.DeleteAllow(ctx, id); err != nil {
			return err
		}
		if origin, ok := audit_log.OriginOf(ctx); ok {
			entry := origin.Entry("allowlist.remove")
			entry.Subject, entry.Before = id, old.AuditState()
			rec.Add(entry)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.reloadAfterChange(ctx)
	return nil
}

// reloadAfterChange logs an error only: the change is stored, and the loop
// allowlist-reload reads it again.
func (s *AllowlistService) reloadAfterChange(ctx context.Context) {
	if err := s.Reload(ctx); err != nil {
		s.core.Log.Error("reload allowlist", "err", err)
	}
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
	_ modules.SchildService                        = (*AllowlistService)(nil)
	_ modules.LoadsStoredState                     = (*AllowlistService)(nil)
	_ modules.ConnectsToOthers                     = (*AllowlistService)(nil)
	_ allowlist.EditsAllowlist                     = (*AllowlistService)(nil)
	_ allowlist.CalledFromHotPath                  = (*AllowlistService)(nil)
	_ dashboard.ProvidesDashboardEndpoints         = (*AllowlistService)(nil)
	_ integration_api.ProvidesIntegrationEndpoints = (*AllowlistService)(nil)
	_ cluster.ProvidesSharedValues                 = (*AllowlistService)(nil)
	_ cluster.ProvidesSharedTables                 = (*AllowlistService)(nil)
	_ cluster.ForgetsErasedClients                 = (*AllowlistService)(nil)
)

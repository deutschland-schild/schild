package impl

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/for_dashboard_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/for_integration_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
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
	store      *store.Store // of Connect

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

func (s *AllowlistService) Connect(others modules.Others) error {
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	s.store = found.Database()
	s.endsBlocks = modules.All[behaviour.EndsBlocks](others)
	return nil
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

func (s *AllowlistService) AllowlistStage() hot_path.AllowlistStage {
	return for_hot_path.NewAllowlistStage(s)
}

func (s *AllowlistService) DashboardEndpoints() []dashboard.Endpoint {
	return for_dashboard_api.Endpoints(s, s.core.Log)
}

func (s *AllowlistService) IntegrationEndpoints() []integrationapi.Endpoint {
	return for_integration_api.Endpoints(s)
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
	version := s.store.AllowVersion(ctx)
	var entries []store.AllowEntry
	for i, e := range s.entriesOfConfig {
		entries = append(entries, store.AllowEntry{ID: fmt.Sprintf("%s%d", configEntryPrefix, i+1), IP: e.IP, CIDR: e.CIDR, Host: e.Host, Label: e.Label,
			Level: e.Level, Expires: e.Expires, CreatedAt: s.core.Started, Source: "config"})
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

// AddEntry writes the entry and its audit entry in one transaction.
func (s *AllowlistService) AddEntry(ctx context.Context, e *store.AllowEntry) error {
	err := s.core.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		if err := s.store.AddAllow(ctx, e); err != nil {
			return err
		}
		if origin, ok := auditlog.OriginOf(ctx); ok {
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

func (s *AllowlistService) RemoveEntry(ctx context.Context, id string) error {
	if strings.HasPrefix(id, configEntryPrefix) {
		return allowlist.ErrEntryOfConfig
	}
	err := s.core.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		old, err := s.store.GetAllow(ctx, id)
		if err != nil {
			return err
		}
		if err := s.store.DeleteAllow(ctx, id); err != nil {
			return err
		}
		if origin, ok := auditlog.OriginOf(ctx); ok {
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
	_ modules.SchildService                       = (*AllowlistService)(nil)
	_ modules.LoadsStoredState                    = (*AllowlistService)(nil)
	_ modules.ConnectsToOthers                    = (*AllowlistService)(nil)
	_ allowlist.EditsAllowlist                    = (*AllowlistService)(nil)
	_ allowlist.OperatorEntries                   = (*AllowlistService)(nil)
	_ allowlist.WebsiteEntries                    = (*AllowlistService)(nil)
	_ allowlist.CalledFromHotPath                 = (*AllowlistService)(nil)
	_ hot_path.ProvidesAllowlistStage             = (*AllowlistService)(nil)
	_ dashboard.ProvidesDashboardEndpoints        = (*AllowlistService)(nil)
	_ integrationapi.ProvidesIntegrationEndpoints = (*AllowlistService)(nil)
)

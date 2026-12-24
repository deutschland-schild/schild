package impl

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/for_cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/for_dashboard_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/for_integration_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/passhash"
)

// AccessLockService has the access locks and maintenance modes of all websites in one
// config: what the gate asks, and the changes, which it stores. All that lasts longer is in
// AccessLockState.
type AccessLockService struct {
	*AccessLockState

	// dependencies
	core  modules.SchildCore
	store *store.Store // of Connect
}

// setByCLI is who set a lock with `schild lock`.
const setByCLI = "cli"

var errUnknownWebsite = errors.New("unknown website")

func NewAccessLockService(core modules.SchildCore, state *AccessLockState) *AccessLockService {
	return &AccessLockService{AccessLockState: state, core: core}
}

// Connect finds the storage, which has the stored locks, and what counts the logins.
func (a *AccessLockService) Connect(others modules.Others) error {
	found, err := modules.FindRequired[storage.Storage](others)
	if err != nil {
		return err
	}
	a.store = found.Database()
	with, err := modules.FindOrAbsent(others, metrics.NoMetrics)
	if err != nil {
		return err
	}
	a.useMetrics(with.Metrics())
	return nil
}

// Load puts in force what lies in schild.db. At a reload the state has it already.
func (a *AccessLockService) Load(ctx context.Context) error {
	if a.loaded {
		return nil
	}
	stored := NewPersistentAccessLockState()
	raw, err := a.store.Get(ctx, StoreKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return fmt.Errorf("access lock: %w", err)
	default:
		if err := json.Unmarshal(raw, stored); err != nil {
			return fmt.Errorf("access lock: %w", err)
		}
		if stored.Entries == nil {
			stored.Entries = map[string]*accesslock.StoredAccessProtection{}
		}
		// FEAT-09: what the maintenance switch stored as a protection before is
		// the maintenance mode now. Same effect, and the website is free for a
		// protection of its own.
		moved := false
		for website, protection := range stored.Entries {
			if isMaintenanceStoredAsProtection(protection.Protection) {
				if stored.Maintenance == nil {
					stored.Maintenance = map[string]*accesslock.StoredMaintenance{}
				}
				stored.Maintenance[website] = &accesslock.StoredMaintenance{Message: protection.Protection.Message, UpdatedAt: protection.UpdatedAt, Actor: protection.Actor, User: protection.User}
				delete(stored.Entries, website)
				moved = true
			}
		}
		if moved {
			if b, err := json.Marshal(stored); err == nil {
				if err := a.store.Put(ctx, StoreKey, b); err != nil {
					return fmt.Errorf("access lock: %w", err)
				}
			}
		}
	}
	a.PutInForce(stored)
	a.reportLogins()
	writeActiveProtections(a.core, stored)
	a.loaded = true
	return nil
}

// reportLogins logs what happens at the login of a locked website.
func (a *AccessLockService) reportLogins() {
	core := a.core
	a.onLogin = func(website string, prefix netip.Prefix, now time.Time) {
		if prefix.IsValid() {
			core.Events.Emit(events.AccessLogin, now, events.AccessLoginData{Website: website, AddressPrefix: prefix.String()},
				eventlog.Index{Site: website, Summary: "access login " + website})
		}
	}
	a.onLockout = func(website string, prefix netip.Prefix, until time.Time) {
		if prefix.IsValid() {
			core.Events.Emit(events.AccessPrefixLocked, time.Now(), events.AccessPrefixLockedData{Website: website, AddressPrefix: prefix.String(), Until: until.UTC().Format(time.RFC3339)},
				eventlog.Index{Site: website, Summary: "access login locked for " + prefix.String()})
		}
		core.Log.Warn("access lock: too many wrong passwords, prefix locked out", "website", website, "prefix", prefix.String(), "until", until)
	}
}

func (*AccessLockService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*AccessLockService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start has nothing to do: no work runs in the background.
func (a *AccessLockService) Start() {}

func (a *AccessLockService) Stop() {}

func (a *AccessLockService) DashboardEndpoints() []dashboard.Endpoint {
	return for_dashboard_api.Endpoints(a, a.core.Log)
}

func (a *AccessLockService) IntegrationEndpoints() []integrationapi.Endpoint {
	return for_integration_api.Endpoints(a)
}

// PauseChanges has every change of a lock wait until the reload is through, also one that
// comes from the group: nobody locks a website that the reload takes away. The configs of a
// gateway share changeLock, so a change through the next one waits as well.
func (a *AccessLockService) PauseChanges() { a.changeLock.Lock() }

func (a *AccessLockService) ResumeChanges() { a.changeLock.Unlock() }

// LockedWebsites are the websites with an access lock or a maintenance mode.
func (a *AccessLockService) LockedWebsites() []string {
	inForce := a.Current()
	websites := slices.Collect(maps.Keys(inForce.Entries))
	return slices.AppendSeq(websites, maps.Keys(inForce.Maintenance))
}

func (a *AccessLockService) SetAccess(ctx context.Context, website string, change accesslock.AccessLockChange) (*accesslock.StoredAccessProtection, error) {
	a.changeLock.Lock()
	defer a.changeLock.Unlock()
	site, ok := a.core.Sites.View().Website(website)
	if !ok {
		return nil, errUnknownWebsite
	}
	if site.Protection != websites.Protected {
		return nil, &access.FieldError{Field: "website", Msg: "not every request of this website runs through schild"}
	}
	now := time.Now().UTC()
	current := a.AccessLockState.Current()
	old := current.Entries[website]
	hash := ""
	switch {
	case change.Password != nil:
		if n := len(*change.Password); n < access.MinPasswordLen || n > access.MaxPasswordLen {
			return nil, &access.FieldError{Field: "password", Msg: "8 to 128 characters"}
		}
		hash = passhash.Hash(*change.Password)
	case change.RemovePassword:
	case old != nil:
		hash = old.Hash
	}
	protection := change.Protection
	protection.Website, protection.Password = website, hash != ""
	if err := protection.CheckShape(); err != nil {
		return nil, err
	}
	next := current.Clone()
	stored := &accesslock.StoredAccessProtection{Protection: protection, Hash: hash, Epoch: newEpoch(old), UpdatedAt: now, Actor: change.Actor, User: change.User}
	next.Entries[website] = stored
	if err := a.storeAndPutInForce(ctx, next, auditlog.One("access_lock.set", website, website, auditedProtection(old), auditedProtection(stored))); err != nil {
		return nil, err
	}
	a.core.Events.Emit(events.AccessProtectionSet, now, events.AccessProtectionChange{Website: website, Scope: protection.Scope, Paths: protection.Paths, Except: protection.Except,
		Password: protection.Password, Addresses: len(protection.Addresses), OwnNetworks: protection.OwnNetworks, Actor: change.Actor, User: change.User},
		eventlog.Index{Site: website, Summary: "access lock " + protection.Scope + " set on " + website})
	a.core.Log.Info("access lock set", "website", website, "scope", protection.Scope, "actor", change.Actor)
	return stored, nil
}

func (a *AccessLockService) RemoveAccess(ctx context.Context, website, actor, user string) (bool, error) {
	a.changeLock.Lock()
	defer a.changeLock.Unlock()
	return a.removeAccess(ctx, website, actor, user, "removed")
}

func (a *AccessLockService) removeAccess(ctx context.Context, website, actor, user, reason string) (bool, error) {
	current := a.AccessLockState.Current()
	old := current.Entries[website]
	if old == nil {
		return false, nil
	}
	next := current.Clone()
	delete(next.Entries, website)
	if err := a.storeAndPutInForce(ctx, next, auditlog.One("access_lock.remove", website, website, auditedProtection(old), nil)); err != nil {
		return false, err
	}
	a.core.Events.Emit(events.AccessProtectionRemoved, time.Now(), events.AccessProtectionEnded{Website: website, Scope: old.Protection.Scope, Actor: actor, User: user, Reason: reason},
		eventlog.Index{Site: website, Summary: "access lock on " + website + " " + reason})
	a.core.Log.Info("access lock ended", "website", website, "reason", reason, "actor", actor)
	return true, nil
}

func (a *AccessLockService) SetMaintenance(ctx context.Context, website string, on bool, message, actor, user string) (*accesslock.StoredMaintenance, error) {
	a.changeLock.Lock()
	defer a.changeLock.Unlock()
	current := a.AccessLockState.Current()
	old := current.Maintenance[website]
	now := time.Now().UTC()
	if !on {
		if old == nil {
			return nil, nil
		}
		next := current.Clone()
		delete(next.Maintenance, website)
		if err := a.storeAndPutInForce(ctx, next, auditlog.One("maintenance.set", website, website, auditedMaintenance(old), auditedMaintenance(nil))); err != nil {
			return nil, err
		}
		a.core.Events.Emit(events.AccessProtectionRemoved, now, events.AccessProtectionEnded{Website: website, Scope: access.ScopeSite, Actor: actor, User: user, Reason: "removed"},
			eventlog.Index{Site: website, Summary: "maintenance mode off for " + website})
		a.core.Log.Info("maintenance mode off", "website", website, "actor", actor)
		return nil, nil
	}
	site, ok := a.core.Sites.View().Website(website)
	if !ok {
		return nil, errUnknownWebsite
	}
	if site.Protection != websites.Protected {
		return nil, &access.FieldError{Field: "website", Msg: "not every request of this website runs through schild"}
	}
	maintenance := &accesslock.StoredMaintenance{Message: message, UpdatedAt: now, Actor: actor, User: user}
	protection := maintenanceAsProtection(website, message)
	if err := protection.CheckShape(); err != nil {
		return nil, err
	}
	next := current.Clone()
	if next.Maintenance == nil {
		next.Maintenance = map[string]*accesslock.StoredMaintenance{}
	}
	next.Maintenance[website] = maintenance
	if err := a.storeAndPutInForce(ctx, next, auditlog.One("maintenance.set", website, website, auditedMaintenance(old), auditedMaintenance(maintenance))); err != nil {
		return nil, err
	}
	if old == nil {
		a.core.Events.Emit(events.AccessProtectionSet, now, events.AccessProtectionChange{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Actor: actor, User: user},
			eventlog.Index{Site: website, Summary: "maintenance mode on for " + website})
		a.core.Log.Info("maintenance mode on", "website", website, "actor", actor)
	}
	return maintenance, nil
}

// storeAndPutInForce writes next to schild.db with the audit entries of the change first,
// and the file for the front last. Called with changeLock held.
func (a *AccessLockService) storeAndPutInForce(ctx context.Context, next *PersistentAccessLockState, auditEntries func(o auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(next)
	if err == nil {
		err = a.core.Audit.Change(ctx, auditEntries, func(ctx context.Context) error { return a.store.Put(ctx, StoreKey, raw) })
	}
	if err != nil {
		return fmt.Errorf("access lock not stored: %w", err)
	}
	a.AccessLockState.PutInForce(next)
	writeActiveProtections(a.core, next)
	return nil
}

// SharedValues are the locks and the maintenance modes of all websites.
func (a *AccessLockService) SharedValues() []cluster.SharedValue {
	return for_cluster.SharedValues(StoreKey, a)
}

// TakeLocks takes the locks of the group in place of the stored ones: old is
// what this node holds, value what the group has.
func (a *AccessLockService) TakeLocks(ctx context.Context, old, value []byte) error {
	shared := NewPersistentAccessLockState()
	if len(value) > 0 {
		if err := json.Unmarshal(value, shared); err != nil {
			return err
		}
	}
	if shared.Entries == nil {
		shared.Entries = map[string]*accesslock.StoredAccessProtection{}
	}
	a.changeLock.Lock()
	defer a.changeLock.Unlock()
	if err := a.store.Swap(ctx, StoreKey, old, value); err != nil {
		return err
	}
	a.AccessLockState.PutInForce(shared)
	writeActiveProtections(a.core, shared)
	return nil
}

// writeActiveProtections writes <storage>/access/active.json for `schild front`.
// A failure is logged: the gate holds the lock either way, only a front
// with schild down would not know.
func writeActiveProtections(core modules.SchildCore, inForce *PersistentAccessLockState) {
	if core.DataDir == "" {
		return
	}
	if err := access.WriteActive(core.DataDir, inForce.activeProtections()); err != nil {
		core.Log.Error("access lock: file for schild front not written", "err", err)
	}
}

// newEpoch returns a random epoch other than the one of old.
func newEpoch(old *accesslock.StoredAccessProtection) uint64 {
	var random [8]byte
	for {
		_, _ = rand.Read(random[:])
		epoch := binary.BigEndian.Uint64(random[:])
		if old == nil || epoch != old.Epoch {
			return epoch
		}
	}
}

// auditedProtection is what access_lock.set and access_lock.remove record of a
// protection. The password stands there by its hash, which the audit log
// never records: it shows that the password changed, not what it is.
func auditedProtection(stored *accesslock.StoredAccessProtection) map[string]any {
	if stored == nil {
		return nil
	}
	audited := auditlog.AsMap(stored.Protection)
	delete(audited, "website")
	delete(audited, "password")
	if stored.Hash != "" {
		audited["password"] = stored.Hash
	}
	return audited
}

// auditedMaintenance is what maintenance.set records.
func auditedMaintenance(maintenance *accesslock.StoredMaintenance) map[string]any {
	if maintenance == nil {
		return map[string]any{"on": false}
	}
	audited := map[string]any{"on": true}
	if maintenance.Message != "" {
		audited["message"] = maintenance.Message
	}
	return audited
}

var (
	_ modules.SchildService                       = (*AccessLockService)(nil)
	_ modules.ConnectsToOthers                    = (*AccessLockService)(nil)
	_ modules.LoadsStoredState                    = (*AccessLockService)(nil)
	_ modules.LocksWebsites                       = (*AccessLockService)(nil)
	_ modules.PausesChangesDuringReload           = (*AccessLockService)(nil)
	_ accesslock.AccessLocks                      = (*AccessLockService)(nil)
	_ dashboard.ProvidesDashboardEndpoints        = (*AccessLockService)(nil)
	_ integrationapi.ProvidesIntegrationEndpoints = (*AccessLockService)(nil)
	_ cluster.HasSharedValues                     = (*AccessLockService)(nil)
)

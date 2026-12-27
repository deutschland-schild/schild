package internal

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal/access_page"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	event_log "github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/passhash"
)

// AccessLockService has the access locks and maintenance modes of all websites in one
// config: what the gate asks, and the changes, which it stores. All that lasts longer is in
// AccessLockState.
type AccessLockService struct {
	*AccessLockState

	// dependencies
	core   modules.SchildCore
	store  *store.Store       // of Connect
	events event_log.EventLog // of Connect
	audit  audit_log.AuditLog // of Connect
}

var errUnknownWebsite = errors.New("unknown website")

func NewAccessLockService(core modules.SchildCore, state *AccessLockState) *AccessLockService {
	return &AccessLockService{AccessLockState: state, core: core}
}

// Connect finds the storage, which has the stored locks, the event log, and what counts the
// logins.
func (a *AccessLockService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	a.store = found.Database()
	with, err := builtModules.FindOrAbsent(metrics.NoMetrics)
	if err != nil {
		return err
	}
	a.useMetrics(with.Metrics())
	if a.events, err = builtModules.FindOrAbsent(event_log.NoEventLog); err != nil {
		return err
	}
	a.audit, err = builtModules.FindOrAbsent(audit_log.NoAuditLog(a.store))
	return err
}

// Load puts in force what lies in schild.db. At a reload the state has it already.
func (a *AccessLockService) Load(ctx context.Context) error {
	if a.loaded {
		return nil
	}
	stored, moved, err := readStoredLocks(ctx, a.store)
	if err != nil {
		return err
	}
	if moved {
		if b, err := json.Marshal(stored); err == nil {
			if err := a.store.Put(ctx, StoreKey, b); err != nil {
				return fmt.Errorf("access lock: %w", err)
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
	log, eventLog := a.core.Log, a.events
	a.onLogin = func(website string, prefix netip.Prefix, now time.Time) {
		if prefix.IsValid() {
			eventLog.Emit(events.AccessLogin, now, events.AccessLoginData{Website: website, AddressPrefix: prefix.String()},
				event_log.Index{Site: website, Summary: "access login " + website})
		}
	}
	a.onLockout = func(website string, prefix netip.Prefix, until time.Time) {
		if prefix.IsValid() {
			eventLog.Emit(events.AccessPrefixLocked, time.Now(), events.AccessPrefixLockedData{Website: website, AddressPrefix: prefix.String(), Until: until.UTC().Format(time.RFC3339)},
				event_log.Index{Site: website, Summary: "access login locked for a network"})
		}
		log.Warn("access lock: too many wrong passwords, prefix locked out", "website", website, "prefix", prefix.String(), "until", until)
	}
}

func (*AccessLockService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*AccessLockService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

// Start has nothing to do: no work runs in the background.
func (a *AccessLockService) Start() {}

func (a *AccessLockService) Stop() {}

// PauseChanges has every change of a lock wait until the reload is through, also one that
// comes from the group: nobody locks a website that the reload takes away. The configs of a
// gateway share changeLock, so a change through the next one waits as well.
func (a *AccessLockService) PauseChanges() { a.changeLock.Lock() }

func (a *AccessLockService) ResumeChanges() { a.changeLock.Unlock() }

// AccessLockChange is one change of the access lock of a website (FEAT-09).
type AccessLockChange struct {
	Protection access.Protection
	// Password: a new shared password; nil keeps the stored one.
	Password       *string
	RemovePassword bool
	Actor          author.Kind
	User           string
}

// SetAccess sets or changes the access lock of a website, and ends all its sessions. The change
// is stored and in force before the call returns, and is in the audit log. An *access.FieldError
// says which value was refused; its field is "website" when not every request of the website runs
// through this gateway.
func (a *AccessLockService) SetAccess(ctx context.Context, website string, change AccessLockChange) (*access_page.StoredAccessProtection, error) {
	a.changeLock.Lock()
	defer a.changeLock.Unlock()
	site, ok := a.core.Websites().Website(website)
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
	stored := &access_page.StoredAccessProtection{Protection: protection, Hash: hash, Epoch: newEpoch(old), UpdatedAt: now, Actor: change.Actor, User: change.User}
	next.Entries[website] = stored
	if err := a.storeAndPutInForce(ctx, next, audit_log.One("access_lock.set", website, website, auditedProtection(old), auditedProtection(stored))); err != nil {
		return nil, err
	}
	a.events.Emit(events.AccessProtectionSet, now, events.AccessProtectionChange{Website: website, Scope: protection.Scope, Paths: protection.Paths, Except: protection.Except,
		Password: protection.Password, Addresses: len(protection.Addresses), OwnNetworks: protection.OwnNetworks, Actor: change.Actor, User: change.User},
		event_log.Index{Site: website, Summary: "access lock " + protection.Scope + " set on " + website})
	a.core.Log.Info("access lock set", "website", website, "scope", protection.Scope, "actor", change.Actor)
	return stored, nil
}

// RemoveAccess ends the access lock of a website; false when there was none.
func (a *AccessLockService) RemoveAccess(ctx context.Context, website string, actor author.Kind, user string) (bool, error) {
	a.changeLock.Lock()
	defer a.changeLock.Unlock()
	return a.removeAccess(ctx, website, actor, user, "removed")
}

func (a *AccessLockService) removeAccess(ctx context.Context, website string, actor author.Kind, user, reason string) (bool, error) {
	current := a.AccessLockState.Current()
	old := current.Entries[website]
	if old == nil {
		return false, nil
	}
	next := current.Clone()
	delete(next.Entries, website)
	if err := a.storeAndPutInForce(ctx, next, audit_log.One("access_lock.remove", website, website, auditedProtection(old), nil)); err != nil {
		return false, err
	}
	a.events.Emit(events.AccessProtectionRemoved, time.Now(), events.AccessProtectionEnded{Website: website, Scope: old.Protection.Scope, Actor: actor, User: user, Reason: reason},
		event_log.Index{Site: website, Summary: "access lock on " + website + " " + reason})
	a.core.Log.Info("access lock ended", "website", website, "reason", reason, "actor", actor)
	return true, nil
}

// SetMaintenance switches the maintenance mode of a website on (or changes its text) or off, and
// leaves its access lock as it is. It returns nil when the mode is off. Its errors are those of
// SetAccess.
func (a *AccessLockService) SetMaintenance(ctx context.Context, website string, on bool, message string, actor author.Kind, user string) (*StoredMaintenance, error) {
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
		if err := a.storeAndPutInForce(ctx, next, audit_log.One("maintenance.set", website, website, auditedMaintenance(old), auditedMaintenance(nil))); err != nil {
			return nil, err
		}
		a.events.Emit(events.AccessProtectionRemoved, now, events.AccessProtectionEnded{Website: website, Scope: access.ScopeSite, Actor: actor, User: user, Reason: "removed"},
			event_log.Index{Site: website, Summary: "maintenance mode off for " + website})
		a.core.Log.Info("maintenance mode off", "website", website, "actor", actor)
		return nil, nil
	}
	site, ok := a.core.Websites().Website(website)
	if !ok {
		return nil, errUnknownWebsite
	}
	if site.Protection != websites.Protected {
		return nil, &access.FieldError{Field: "website", Msg: "not every request of this website runs through schild"}
	}
	maintenance := &StoredMaintenance{Message: message, UpdatedAt: now, Actor: actor, User: user}
	protection := maintenance.AsProtection(website)
	if err := protection.CheckShape(); err != nil {
		return nil, err
	}
	next := current.Clone()
	if next.Maintenance == nil {
		next.Maintenance = map[string]*StoredMaintenance{}
	}
	next.Maintenance[website] = maintenance
	if err := a.storeAndPutInForce(ctx, next, audit_log.One("maintenance.set", website, website, auditedMaintenance(old), auditedMaintenance(maintenance))); err != nil {
		return nil, err
	}
	if old == nil {
		a.events.Emit(events.AccessProtectionSet, now, events.AccessProtectionChange{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Actor: actor, User: user},
			event_log.Index{Site: website, Summary: "maintenance mode on for " + website})
		a.core.Log.Info("maintenance mode on", "website", website, "actor", actor)
	}
	return maintenance, nil
}

// storeAndPutInForce writes next to schild.db with the audit entries of the change first,
// and the file for the front last. Called with changeLock held.
func (a *AccessLockService) storeAndPutInForce(ctx context.Context, next *PersistentAccessLockState, auditEntries func(o audit_log.Origin) []audit_log.AuditEntry) error {
	raw, err := json.Marshal(next)
	if err == nil {
		err = a.audit.Change(ctx, auditEntries, func(ctx context.Context) error { return a.store.Put(ctx, StoreKey, raw) })
	}
	if err != nil {
		return fmt.Errorf("access lock not stored: %w", err)
	}
	a.AccessLockState.PutInForce(next)
	writeActiveProtections(a.core, next)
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
func newEpoch(old *access_page.StoredAccessProtection) uint64 {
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
func auditedProtection(stored *access_page.StoredAccessProtection) map[string]any {
	if stored == nil {
		return nil
	}
	audited := audit_log.AsMap(stored.Protection)
	delete(audited, "website")
	delete(audited, "password")
	if stored.Hash != "" {
		audited["password"] = stored.Hash
	}
	return audited
}

// auditedMaintenance is what maintenance.set records.
func auditedMaintenance(maintenance *StoredMaintenance) map[string]any {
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
	_ modules.SchildService                        = (*AccessLockService)(nil)
	_ modules.ConnectsToOthers                     = (*AccessLockService)(nil)
	_ modules.LoadsStoredState                     = (*AccessLockService)(nil)
	_ modules.PausesChangesDuringReload            = (*AccessLockService)(nil)
	_ accesslock.CalledFromHotPath                 = (*AccessLockService)(nil)
	_ dashboard.ProvidesDashboardEndpoints         = (*AccessLockService)(nil)
	_ integration_api.ProvidesIntegrationEndpoints = (*AccessLockService)(nil)
	_ cluster.ProvidesSharedValues                 = (*AccessLockService)(nil)
)

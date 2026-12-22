package accesslock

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
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/passhash"
)

// Who set a lock.
const (
	setByDashboard = "dashboard"
	setByCLI       = "cli"
)

// ErrWebsite: the website is unknown here.
var ErrWebsite = errors.New("unknown website")

// Change is one change of the access lock of a website (FEAT-09).
type Change struct {
	Protection access.Protection
	// Password: a new shared password; nil keeps the stored one.
	Password       *string
	RemovePassword bool
	Actor, User    string
}

// Service is the access lock in one config: what the gate asks, and the changes,
// which it stores. All that lasts longer is in AccessLockState.
type Service struct {
	*AccessLockState
	core modules.SchildCore
}

// NewService returns the access lock of a config, on the lock of the gateway.
func NewService(core modules.SchildCore, l *AccessLockState) *Service {
	return &Service{AccessLockState: l, core: core}
}

// HoldLocks lets a reload finish before a lock changes: nobody locks a website that
// the reload takes away.
func (a *Service) HoldLocks() (release func()) {
	a.mu.Lock()
	return sync.OnceFunc(a.mu.Unlock)
}

// LockedWebsites are the websites with an access lock or a maintenance mode.
func (a *Service) LockedWebsites() []string {
	st := a.Current()
	ids := slices.Collect(maps.Keys(st.Entries))
	return slices.AppendSeq(ids, maps.Keys(st.Maintenance))
}

// Load returns the lock with the protections in schild.db. A gateway without
// protections still gets one: it costs one map lookup per request.
func Load(ctx context.Context, core modules.SchildCore) (*AccessLockState, error) {
	st := NewPersistentAccessLockState()
	raw, err := core.Store.Get(ctx, StoreKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return nil, fmt.Errorf("access lock: %w", err)
	default:
		if err := json.Unmarshal(raw, st); err != nil {
			return nil, fmt.Errorf("access lock: %w", err)
		}
		if st.Entries == nil {
			st.Entries = map[string]*Entry{}
		}
		// FEAT-09: what the maintenance switch stored as a protection before is
		// the maintenance mode now. Same effect, and the website is free for a
		// protection of its own.
		moved := false
		for id, e := range st.Entries {
			if IsMaintenance(e.Protection) {
				if st.Maintenance == nil {
					st.Maintenance = map[string]*Maintenance{}
				}
				st.Maintenance[id] = &Maintenance{Message: e.Protection.Message, UpdatedAt: e.UpdatedAt, Actor: e.Actor, User: e.User}
				delete(st.Entries, id)
				moved = true
			}
		}
		if moved {
			if b, err := json.Marshal(st); err == nil {
				if err := core.Store.Put(ctx, StoreKey, b); err != nil {
					return nil, fmt.Errorf("access lock: %w", err)
				}
			}
		}
	}
	l := New()
	l.Store(st)
	l.OnResult = func(r string) { core.Metrics.AccessLogins.WithLabelValues(r).Inc() }
	l.OnLogin = func(website string, p netip.Prefix, now time.Time) {
		if p.IsValid() {
			core.Events.Emit(events.AccessLogin, now, events.AccessLoginData{Website: website, AddressPrefix: p.String()},
				eventlog.Index{Site: website, Summary: "access login " + website})
		}
	}
	l.OnLockout = func(website string, p netip.Prefix, until time.Time) {
		if p.IsValid() {
			core.Events.Emit(events.AccessPrefixLocked, time.Now(), events.AccessPrefixLockedData{Website: website, AddressPrefix: p.String(), Until: until.UTC().Format(time.RFC3339)},
				eventlog.Index{Site: website, Summary: "access login locked for " + p.String()})
		}
		core.Log.Warn("access lock: too many wrong passwords, prefix locked out", "website", website, "prefix", p.String(), "until", until)
	}
	writeAccessActive(core, st)
	return l, nil
}

// SetAccess sets or changes the protection of a website. It is in force
// before it returns and every session of the website ends. A validation
// error is an *access.FieldError.
func (a *Service) SetAccess(ctx context.Context, website string, c Change) (*Entry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w, ok := a.core.Sites.View().Website(website)
	if !ok {
		return nil, ErrWebsite
	}
	if w.Protection != websites.Protected {
		return nil, &access.FieldError{Field: "website", Msg: "not every request of this website runs through schild"}
	}
	now := time.Now().UTC()
	cur := a.AccessLockState.Current()
	old := cur.Entries[website]
	hash := ""
	switch {
	case c.Password != nil:
		if n := len(*c.Password); n < access.MinPasswordLen || n > access.MaxPasswordLen {
			return nil, &access.FieldError{Field: "password", Msg: "8 to 128 characters"}
		}
		hash = passhash.Hash(*c.Password)
	case c.RemovePassword:
	case old != nil:
		hash = old.Hash
	}
	p := c.Protection
	p.Website, p.Password = website, hash != ""
	if err := p.CheckShape(); err != nil {
		return nil, err
	}
	next := cur.Clone()
	e := &Entry{Protection: p, Hash: hash, Epoch: newEpoch(old), UpdatedAt: now, Actor: c.Actor, User: c.User}
	next.Entries[website] = e
	if err := a.storeAccess(ctx, next, auditlog.One("access_lock.set", website, website, accessState(old), accessState(e))); err != nil {
		return nil, err
	}
	a.core.Events.Emit(events.AccessProtectionSet, now, events.AccessProtectionChange{Website: website, Scope: p.Scope, Paths: p.Paths, Except: p.Except,
		Password: p.Password, Addresses: len(p.Addresses), OwnNetworks: p.OwnNetworks, Actor: c.Actor, User: c.User},
		eventlog.Index{Site: website, Summary: "access lock " + p.Scope + " set on " + website})
	a.core.Log.Info("access lock set", "website", website, "scope", p.Scope, "actor", c.Actor)
	return e, nil
}

// RemoveAccess ends the protection of a website; false when there was none.
func (a *Service) RemoveAccess(ctx context.Context, website, actor, user string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.removeAccess(ctx, website, actor, user, "removed")
}

func (a *Service) removeAccess(ctx context.Context, website, actor, user, reason string) (bool, error) {
	cur := a.AccessLockState.Current()
	old := cur.Entries[website]
	if old == nil {
		return false, nil
	}
	next := cur.Clone()
	delete(next.Entries, website)
	if err := a.storeAccess(ctx, next, auditlog.One("access_lock.remove", website, website, accessState(old), nil)); err != nil {
		return false, err
	}
	a.core.Events.Emit(events.AccessProtectionRemoved, time.Now(), events.AccessProtectionEnded{Website: website, Scope: old.Protection.Scope, Actor: actor, User: user, Reason: reason},
		eventlog.Index{Site: website, Summary: "access lock on " + website + " " + reason})
	a.core.Log.Info("access lock ended", "website", website, "reason", reason, "actor", actor)
	return true, nil
}

// SetMaintenance switches the maintenance mode of a website on (or changes
// its text) or off (FEAT-09). It is in force before it returns and leaves the
// protection of the website as it is. A validation error is an
// *access.FieldError.
func (a *Service) SetMaintenance(ctx context.Context, website string, on bool, message, actor, user string) (*Maintenance, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.AccessLockState.Current()
	old := cur.Maintenance[website]
	now := time.Now().UTC()
	if !on {
		if old == nil {
			return nil, nil
		}
		next := cur.Clone()
		delete(next.Maintenance, website)
		if err := a.storeAccess(ctx, next, auditlog.One("maintenance.set", website, website, maintenanceState(old), maintenanceState(nil))); err != nil {
			return nil, err
		}
		a.core.Events.Emit(events.AccessProtectionRemoved, now, events.AccessProtectionEnded{Website: website, Scope: access.ScopeSite, Actor: actor, User: user, Reason: "removed"},
			eventlog.Index{Site: website, Summary: "maintenance mode off for " + website})
		a.core.Log.Info("maintenance mode off", "website", website, "actor", actor)
		return nil, nil
	}
	w, ok := a.core.Sites.View().Website(website)
	if !ok {
		return nil, ErrWebsite
	}
	if w.Protection != websites.Protected {
		return nil, &access.FieldError{Field: "website", Msg: "not every request of this website runs through schild"}
	}
	m := &Maintenance{Message: message, UpdatedAt: now, Actor: actor, User: user}
	if err := m.Protection(website).CheckShape(); err != nil {
		return nil, err
	}
	next := cur.Clone()
	if next.Maintenance == nil {
		next.Maintenance = map[string]*Maintenance{}
	}
	next.Maintenance[website] = m
	if err := a.storeAccess(ctx, next, auditlog.One("maintenance.set", website, website, maintenanceState(old), maintenanceState(m))); err != nil {
		return nil, err
	}
	if old == nil {
		a.core.Events.Emit(events.AccessProtectionSet, now, events.AccessProtectionChange{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Actor: actor, User: user},
			eventlog.Index{Site: website, Summary: "maintenance mode on for " + website})
		a.core.Log.Info("maintenance mode on", "website", website, "actor", actor)
	}
	return m, nil
}

// accessState is what access_lock.set and access_lock.remove record of a
// protection. The password stands there by its hash, which the audit log
// never records: it shows that the password changed, not what it is.
func accessState(e *Entry) map[string]any {
	if e == nil {
		return nil
	}
	m := auditlog.AsMap(e.Protection)
	delete(m, "website")
	delete(m, "password")
	if e.Hash != "" {
		m["password"] = e.Hash
	}
	return m
}

// maintenanceState is what maintenance.set records.
func maintenanceState(m *Maintenance) map[string]any {
	if m == nil {
		return map[string]any{"on": false}
	}
	out := map[string]any{"on": true}
	if m.Message != "" {
		out["message"] = m.Message
	}
	return out
}

// storeAccess writes next to schild.db with the entries of the change,
// then swaps it in and rewrites the file for the front. Called with
// mu held.
func (a *Service) storeAccess(ctx context.Context, next *PersistentAccessLockState, entries func(o auditlog.Origin) []auditlog.Entry) error {
	raw, err := json.Marshal(next)
	if err == nil {
		err = a.core.Audit.Change(ctx, entries, func(ctx context.Context) error { return a.core.Store.Put(ctx, StoreKey, raw) })
	}
	if err != nil {
		return fmt.Errorf("access lock not stored: %w", err)
	}
	a.AccessLockState.Store(next)
	writeAccessActive(a.core, next)
	return nil
}

// writeAccessActive writes <storage>/access/active.json for `schild front`.
// A failure is logged: the gate holds the lock either way, only a front
// with schild down would not know.
func writeAccessActive(core modules.SchildCore, st *PersistentAccessLockState) {
	if core.DataDir == "" {
		return
	}
	if err := access.WriteActive(core.DataDir, st.Active()); err != nil {
		core.Log.Error("access lock: file for schild front not written", "err", err)
	}
}

// newEpoch returns a random epoch other than the one of old.
func newEpoch(old *Entry) uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		e := binary.BigEndian.Uint64(b[:])
		if old == nil || e != old.Epoch {
			return e
		}
	}
}

// Start and Stop make the lock a module: it has nothing that runs by itself.
func (a *Service) Start() {}

func (a *Service) Stop() {}

var _ modules.LocksWebsites = (*Service)(nil)

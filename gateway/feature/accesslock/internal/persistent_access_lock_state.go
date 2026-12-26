package internal

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal/access_page"
	"github.com/deutschland-schild/schild/gateway/feature/storage"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// PersistentAccessLockState is what lies in schild.db: the session key of this
// gateway, the protections and the maintenance modes by website id. The gateway reads it
// once, at its start, and keeps a copy in memory for the gate. A change is written to
// schild.db first, then it replaces the copy: a value in use is never changed, Clone it.
type PersistentAccessLockState struct {
	Key         []byte                                         `json:"key"`
	Entries     map[string]*access_page.StoredAccessProtection `json:"entries"`
	Maintenance map[string]*StoredMaintenance                  `json:"maintenance,omitempty"`
}

// StoreKey is the row of schild.db.
const StoreKey = "access_protections_v1"

// NewPersistentAccessLockState has a new session key and no protection.
func NewPersistentAccessLockState() *PersistentAccessLockState {
	k := make([]byte, access.KeyLen)
	_, _ = rand.Read(k)
	return &PersistentAccessLockState{Key: k, Entries: map[string]*access_page.StoredAccessProtection{}}
}

// Clone copies s deep enough to change entries.
func (s *PersistentAccessLockState) Clone() *PersistentAccessLockState {
	copied := &PersistentAccessLockState{Key: append([]byte(nil), s.Key...), Entries: make(map[string]*access_page.StoredAccessProtection, len(s.Entries))}
	for website, protection := range s.Entries {
		changeable := *protection
		copied.Entries[website] = &changeable
	}
	if len(s.Maintenance) > 0 {
		copied.Maintenance = make(map[string]*StoredMaintenance, len(s.Maintenance))
		for website, maintenance := range s.Maintenance {
			changeable := *maintenance
			copied.Maintenance[website] = &changeable
		}
	}
	return copied
}

// activeProtections is what the file for `schild front` holds.
func (s *PersistentAccessLockState) activeProtections() access.Active {
	active := access.Active{Version: 1}
	for website, stored := range s.Entries {
		active.Protections = append(active.Protections, access.ActiveRecord{Website: website, Scope: stored.Protection.Scope})
	}
	for website := range s.Maintenance {
		active.Protections = append(active.Protections, access.ActiveRecord{Website: website, Scope: access.ScopeSite})
	}
	return active
}

// isMaintenanceStoredAsProtection reports whether p is what the maintenance switch stored as a
// protection before FEAT-09: the whole website, no password, no addresses, no
// except path, own networks.
func isMaintenanceStoredAsProtection(p access.Protection) bool {
	return p.Scope == access.ScopeSite && !p.Password && len(p.Addresses) == 0 && len(p.Except) == 0 && p.OwnNetworks
}

// readStoredLocks reads the row of schild.db, and a new state when there is none. moved: it
// had maintenance modes that the switch stored as a protection before FEAT-09. In the state
// they are what they are now: the effect is the same, and the website is free for a
// protection of its own.
func readStoredLocks(ctx context.Context, from *store.Store) (stored *PersistentAccessLockState, moved bool, err error) {
	stored = NewPersistentAccessLockState()
	raw, err := from.Get(ctx, StoreKey)
	if errors.Is(err, store.ErrNotFound) {
		return stored, false, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, stored)
	}
	if err != nil {
		return nil, false, fmt.Errorf("access lock: %w", err)
	}
	if stored.Entries == nil {
		stored.Entries = map[string]*access_page.StoredAccessProtection{}
	}
	for website, protection := range stored.Entries {
		if !isMaintenanceStoredAsProtection(protection.Protection) {
			continue
		}
		if stored.Maintenance == nil {
			stored.Maintenance = map[string]*StoredMaintenance{}
		}
		stored.Maintenance[website] = &StoredMaintenance{Message: protection.Protection.Message, UpdatedAt: protection.UpdatedAt, Actor: protection.Actor, User: protection.User}
		delete(stored.Entries, website)
		moved = true
	}
	return stored, moved, nil
}

// storedLockedWebsites are the websites with an access lock or a maintenance mode, sorted,
// as the schild.db of the data directory has them. A lock is stored before it is in force.
// It is for the factory, which has no service to ask, and writes nothing. A database that is
// not there is an error like any other that cannot be read: the factory asks while a gateway
// runs, and that one has the database open and knows its locks.
func storedLockedWebsites(ctx context.Context, dataDir string) ([]string, error) {
	database, err := storage.OpenForReading(dataDir)
	if err != nil {
		return nil, fmt.Errorf("access lock: nobody knows which websites are locked, schild.db cannot be read: %w", err)
	}
	defer database.Close()
	stored, _, err := readStoredLocks(ctx, database)
	if err != nil {
		return nil, err
	}
	locked := slices.AppendSeq(slices.Collect(maps.Keys(stored.Entries)), maps.Keys(stored.Maintenance))
	slices.Sort(locked)
	return slices.Compact(locked), nil
}

// StoredMaintenance is the maintenance mode of one website (FEAT-09): the whole
// website closed, the own networks of the allowlist as the only way in. It
// is a switch of its own next to the protection of the website: with both
// set, a visitor from an own network passes the maintenance mode and then
// meets the protection as usual.
type StoredMaintenance struct {
	Message   string      `json:"message,omitempty"`
	UpdatedAt time.Time   `json:"updated_at"`
	Actor     author.Kind `json:"actor"` // dashboard | cli
	User      string      `json:"user,omitempty"`
}

// AsProtection is the maintenance mode of website as contract/access decides it: the whole
// website, own networks, nothing else.
func (m *StoredMaintenance) AsProtection(website string) access.Protection {
	return access.Protection{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Message: m.Message}
}

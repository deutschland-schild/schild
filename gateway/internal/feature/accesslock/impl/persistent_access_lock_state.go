package impl

import (
	"crypto/rand"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
)

// PersistentAccessLockState is what lies in schild.db: the session key of this
// gateway, the protections and the maintenance modes by website id. The gateway reads it
// once, at its start, and keeps a copy in memory for the gate. A change is written to
// schild.db first, then it replaces the copy: a value in use is never changed, Clone it.
type PersistentAccessLockState struct {
	Key         []byte                             `json:"key"`
	Entries     map[string]*StoredAccessProtection `json:"entries"`
	Maintenance map[string]*StoredMaintenance      `json:"maintenance,omitempty"`
}

// StoredAccessProtection is the access lock of one website, and who set it.
type StoredAccessProtection struct {
	Protection access.Protection `json:"protection"`
	// Hash is the Argon2id hash of the shared password; empty = none.
	Hash string `json:"hash,omitempty"`
	// Epoch changes with every change; a session cookie names it.
	Epoch     uint64    `json:"epoch"`
	UpdatedAt time.Time `json:"updated_at"`
	Actor     string    `json:"actor"` // dashboard | cli
	User      string    `json:"user,omitempty"`
}

// StoredMaintenance is the maintenance mode of one website (FEAT-09): the whole
// website closed, the own networks of the allowlist as the only way in. It
// is a switch of its own next to the protection of the website: with both
// set, a visitor from an own network passes the maintenance mode and then
// meets the protection as usual.
type StoredMaintenance struct {
	Message   string    `json:"message,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	Actor     string    `json:"actor"` // dashboard | cli
	User      string    `json:"user,omitempty"`
}

// StoreKey is the row of schild.db.
const StoreKey = "access_protections_v1"

// NewPersistentAccessLockState has a new session key and no protection.
func NewPersistentAccessLockState() *PersistentAccessLockState {
	k := make([]byte, access.KeyLen)
	_, _ = rand.Read(k)
	return &PersistentAccessLockState{Key: k, Entries: map[string]*StoredAccessProtection{}}
}

// Clone copies s deep enough to change entries.
func (s *PersistentAccessLockState) Clone() *PersistentAccessLockState {
	copied := &PersistentAccessLockState{Key: append([]byte(nil), s.Key...), Entries: make(map[string]*StoredAccessProtection, len(s.Entries))}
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

// protection is the maintenance mode as the contract decides it: scope
// site, own networks, nothing else.
func (m *StoredMaintenance) protection(website string) access.Protection {
	return access.Protection{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Message: m.Message}
}

// isMaintenanceStoredAsProtection reports whether p is what the maintenance switch stored as a
// protection before FEAT-09: the whole website, no password, no addresses, no
// except path, own networks.
func isMaintenanceStoredAsProtection(p access.Protection) bool {
	return p.Scope == access.ScopeSite && !p.Password && len(p.Addresses) == 0 && len(p.Except) == 0 && p.OwnNetworks
}

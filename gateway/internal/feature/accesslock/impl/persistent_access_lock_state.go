package impl

import (
	"crypto/rand"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

// PersistentAccessLockState is what lies in schild.db: the session key of this
// gateway, the protections and the maintenance modes by website id. The gateway reads it
// once, at its start, and keeps a copy in memory for the gate. A change is written to
// schild.db first, then it replaces the copy: a value in use is never changed, Clone it.
type PersistentAccessLockState struct {
	Key         []byte                                        `json:"key"`
	Entries     map[string]*accesslock.StoredAccessProtection `json:"entries"`
	Maintenance map[string]*accesslock.StoredMaintenance      `json:"maintenance,omitempty"`
}

// StoreKey is the row of schild.db.
const StoreKey = "access_protections_v1"

// NewPersistentAccessLockState has a new session key and no protection.
func NewPersistentAccessLockState() *PersistentAccessLockState {
	k := make([]byte, access.KeyLen)
	_, _ = rand.Read(k)
	return &PersistentAccessLockState{Key: k, Entries: map[string]*accesslock.StoredAccessProtection{}}
}

// Clone copies s deep enough to change entries.
func (s *PersistentAccessLockState) Clone() *PersistentAccessLockState {
	copied := &PersistentAccessLockState{Key: append([]byte(nil), s.Key...), Entries: make(map[string]*accesslock.StoredAccessProtection, len(s.Entries))}
	for website, protection := range s.Entries {
		changeable := *protection
		copied.Entries[website] = &changeable
	}
	if len(s.Maintenance) > 0 {
		copied.Maintenance = make(map[string]*accesslock.StoredMaintenance, len(s.Maintenance))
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

// maintenanceAsProtection is the maintenance mode as the contract decides it: scope
// site, own networks, nothing else.
func maintenanceAsProtection(website, message string) access.Protection {
	return access.Protection{Website: website, Scope: access.ScopeSite, OwnNetworks: true, Message: message}
}

// isMaintenanceStoredAsProtection reports whether p is what the maintenance switch stored as a
// protection before FEAT-09: the whole website, no password, no addresses, no
// except path, own networks.
func isMaintenanceStoredAsProtection(p access.Protection) bool {
	return p.Scope == access.ScopeSite && !p.Password && len(p.Addresses) == 0 && len(p.Except) == 0 && p.OwnNetworks
}

package accesslock

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
)

// AccessLocks are the access locks and maintenance modes of all websites.
//
// A change is stored and in force before the call returns, and is in the audit log. An
// *access.FieldError says which value was refused; its field is "website" when not every
// request of the website runs through this gateway.
type AccessLocks interface {
	// Lookup returns the access lock of website, nil without one.
	Lookup(website string) *StoredAccessProtection
	// SetAccess sets or changes the access lock of a website, and ends all its sessions.
	SetAccess(ctx context.Context, website string, change AccessLockChange) (*StoredAccessProtection, error)
	// RemoveAccess ends the access lock of a website; false when there was none.
	RemoveAccess(ctx context.Context, website string, actor author.Kind, user string) (bool, error)
	// MaintenanceOf returns the maintenance mode of website, nil when it is off.
	MaintenanceOf(website string) *StoredMaintenance
	// SetMaintenance switches the maintenance mode of a website on (or changes its text) or
	// off, and leaves its access lock as it is. It returns nil when the mode is off.
	SetMaintenance(ctx context.Context, website string, on bool, message string, actor author.Kind, user string) (*StoredMaintenance, error)
}

// AccessLockChange is one change of the access lock of a website (FEAT-09).
type AccessLockChange struct {
	Protection access.Protection
	// Password: a new shared password; nil keeps the stored one.
	Password       *string
	RemovePassword bool
	Actor          author.Kind
	User           string
}

// StoredAccessProtection is the access lock of one website, and who set it.
type StoredAccessProtection struct {
	Protection access.Protection `json:"protection"`
	// Hash is the Argon2id hash of the shared password; empty = none.
	Hash string `json:"hash,omitempty"`
	// Epoch changes with every change; a session cookie names it.
	Epoch     uint64      `json:"epoch"`
	UpdatedAt time.Time   `json:"updated_at"`
	Actor     author.Kind `json:"actor"` // dashboard | cli
	User      string      `json:"user,omitempty"`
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

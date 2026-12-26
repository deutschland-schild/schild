package access_page

import (
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
)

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

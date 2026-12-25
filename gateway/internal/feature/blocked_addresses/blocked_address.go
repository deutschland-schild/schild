package blocked_addresses

import (
	"time"

	"github.com/deutschland-schild/schild/contract/author"
)

// BlockedAddress is an address or a network that is blocked for one website. It is
// stored in this form.
type BlockedAddress struct {
	ID         string      `json:"id"`
	Website    string      `json:"website"`
	IP         string      `json:"ip,omitempty"`
	CIDR       string      `json:"cidr,omitempty"`
	Reason     string      `json:"reason"`
	Since      time.Time   `json:"since"`
	Until      time.Time   `json:"until"`
	SetBy      author.Kind `json:"set_by"` // integration | dashboard
	TokenID    string      `json:"token_id,omitempty"`
	TokenLabel string      `json:"token_label,omitempty"`
	Actor      string      `json:"actor,omitempty"`
}

// Expired reports whether the block is over at now.
func (b BlockedAddress) Expired(now time.Time) bool {
	return !b.Until.IsZero() && !now.Before(b.Until)
}

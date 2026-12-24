package crawlers

import (
	"errors"
	"time"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
)

// PolicyChange is who changes a policy and why. Preset is the preset it came from, "" for none.
type PolicyChange struct {
	Preset                           string
	Actor, User, TokenID, TokenLabel string
	Reason                           string
}

// StoredPolicy is the policy of one website, and who set it last.
type StoredPolicy struct {
	Policy     cc.Policy `json:"policy"`
	UpdatedAt  time.Time `json:"updated_at"`
	Actor      string    `json:"actor"` // dashboard | agent
	User       string    `json:"user,omitempty"`
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
}

// ErrUnknownWebsite: this gateway has no such website.
var ErrUnknownWebsite = errors.New("unknown website")

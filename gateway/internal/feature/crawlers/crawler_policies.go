package crawlers

import (
	"context"
	"errors"
	"time"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
)

// CrawlerPolicies are the policies of all websites, for those who show and change them.
type CrawlerPolicies interface {
	// StoredPolicyOf returns nil for a website without a policy.
	StoredPolicyOf(website string) *StoredPolicy
	// SetPolicy changes the policy of a website. next gets the stored policy and returns
	// the new one, which is in force before SetPolicy returns. A validation error is a
	// *FieldError of contract/crawlers; its Field "website" means that not every request
	// of the website runs through schild.
	SetPolicy(ctx context.Context, website string, next func(current cc.Policy) (cc.Policy, error), change PolicyChange) (*StoredPolicy, error)
	// Catalogue returns the bots a policy can name. There are none in a build without the
	// module schild.bots.
	Catalogue() (version string, bots []cc.CatalogueEntry)
	// IsKnownBot reports whether id is the name of a bot in the catalogue.
	IsKnownBot(id string) bool
	// CountsOf returns what the policy of a website did, the most requests first: for the
	// bots it names, and those with a count.
	CountsOf(website string) []cc.BotCount
	// CountingSince is when the counts began.
	CountingSince() time.Time
}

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

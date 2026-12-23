package humancheck

import (
	"context"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
)

// HumanCheckPolicies are the policies of all websites, for those who show and change them.
type HumanCheckPolicies interface {
	// PolicyOf returns the policy of a website, with the default for what it leaves open.
	// Without one the check is off, and UpdatedAt is zero.
	PolicyOf(website string) StoredHumanCheckPolicy
	// SetPolicy is in force before it returns. A policy that is not valid is a *FieldError
	// of contract/humancheck.
	SetPolicy(ctx context.Context, website string, policy hc.Policy, actor, user string) (*StoredHumanCheckPolicy, error)
	RemovePolicy(ctx context.Context, website string) error
	// Counts are those of all websites together.
	Counts() HumanCheckCounters
}

// StoredHumanCheckPolicy is the policy of one website, and who set it.
type StoredHumanCheckPolicy struct {
	Policy    hc.Policy `json:"policy"`
	UpdatedAt time.Time `json:"updated_at"`
	Actor     string    `json:"actor"` // dashboard | agent | cli
	User      string    `json:"user,omitempty"`
}

// HumanCheckCounters count since the start of the gateway, never by visitor.
type HumanCheckCounters struct {
	Served  uint64 `json:"served"`
	Passed  uint64 `json:"passed"`
	NoJS    uint64 `json:"nojs"`
	Invalid uint64 `json:"invalid"`
}

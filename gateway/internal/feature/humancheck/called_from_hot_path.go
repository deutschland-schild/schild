package humancheck

import (
	"net/netip"
)

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// InForce returns the policy of a website, nil without one, and the keys. Both are
	// never changed.
	InForce(website string) (*StoredHumanCheckPolicy, *HumanCheckKeys)
	// VerifiedBotCategory is the category of the bot that a client names, such as
	// "search_engine". It is "" for a client that names none, or whose address is not that
	// of the bot.
	VerifiedBotCategory(userAgent string, client netip.Addr) string
	Count(outcome HumanCheckOutcome)
}

// HumanCheckKeys sign the tasks and the cookies. The keys before stay valid next to them.
type HumanCheckKeys struct {
	// Prefix begins the addresses of the check.
	Prefix           string `json:"prefix"`
	PrevPrefix       string `json:"prev_prefix,omitempty"`
	ChallengeKey     []byte `json:"challenge_key"`
	PrevChallengeKey []byte `json:"prev_challenge_key,omitempty"`
	ClearanceKey     []byte `json:"clearance_key"`
	PrevClearanceKey []byte `json:"prev_clearance_key,omitempty"`
}

// HumanCheckOutcome is a number of HumanCheckCounters.
type HumanCheckOutcome uint8

const (
	CountServed HumanCheckOutcome = iota
	CountPassed
	CountNoJS
	CountInvalid
)

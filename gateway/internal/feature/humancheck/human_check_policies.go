package humancheck

import (
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
)

// StoredHumanCheckPolicy is the policy of one website, and who set it.
type StoredHumanCheckPolicy struct {
	Policy    hc.Policy   `json:"policy"`
	UpdatedAt time.Time   `json:"updated_at"`
	Actor     author.Kind `json:"actor"` // dashboard | agent | cli
	User      string      `json:"user,omitempty"`
}

// HumanCheckCounters count since the start of the gateway, never by visitor.
type HumanCheckCounters struct {
	Served  uint64 `json:"served"`
	Passed  uint64 `json:"passed"`
	NoJS    uint64 `json:"nojs"`
	Invalid uint64 `json:"invalid"`
}

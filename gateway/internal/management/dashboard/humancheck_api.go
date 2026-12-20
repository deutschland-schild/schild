package dashboard

import (
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
)

// The browser verification (ADR-0017) is reached through these consumer-side
// DTOs: internal/app converts the gateway's human check state here, so the
// dashboard does not import internal/feature/humancheck.

// HumanCheckEntry is the browser verification entry of one website.
type HumanCheckEntry struct {
	Policy    hc.Policy
	UpdatedAt time.Time
	Actor     string
	User      string
}

// HumanCheckCounters are the counters of the browser check.
type HumanCheckCounters struct {
	Served  uint64 `json:"served"`
	Passed  uint64 `json:"passed"`
	NoJS    uint64 `json:"nojs"`
	Invalid uint64 `json:"invalid"`
}

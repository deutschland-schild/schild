package modules

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// ForWAF is what the app does for the module schild.waf. TEMPORARY: until the
// settings, the rule exceptions and the counters have a place of their own.
type ForWAF struct {
	Settings waf.RuleSettings
	// Exceptions are the rule exceptions in force as SecLang (ADR-0006).
	Exceptions func() (string, error)
	// Mode is the mode the gate runs in.
	Mode func() string
	// Hits are the rule hits of the last 24 h by rule id and the requests of
	// that window.
	Hits func(now time.Time) (map[string]int64, int64)
	// Websites are the ids of the websites schild serves.
	Websites func() []string
	// OnLocal is called with the text of rules.d after it changed.
	OnLocal func(text string)
	// ReloadShared calls Rules.ReloadShared, and again when the rules did not
	// build.
	ReloadShared func(ctx context.Context)
	Now          func() time.Time
}

package allow

import (
	"errors"
	"time"
)

// TTL is for how long a new entry of the allowlist, or an exception, is made: one of the
// choices of the dashboard and of `schild allow`. The zero value is as good as Unlimited.
type TTL struct {
	name     string
	duration time.Duration
}

var (
	OneDay     = TTL{"24h", 24 * time.Hour}
	SevenDays  = TTL{"7d", 7 * 24 * time.Hour}
	ThirtyDays = TTL{"30d", 30 * 24 * time.Hour}
	Unlimited  = TTL{name: "never"}
)

func ParseTTL(name string) (TTL, error) {
	for _, t := range []TTL{OneDay, SevenDays, ThirtyDays, Unlimited} {
		if t.name == name {
			return t, nil
		}
	}
	return TTL{}, errors.New("24h, 7d, 30d or never")
}

func (t TTL) String() string { return t.name }

// IsLimited reports whether it ends at all.
func (t TTL) IsLimited() bool { return t.duration > 0 }

// EndsAt is the end of a limited one that starts at now.
func (t TTL) EndsAt(now time.Time) time.Time { return now.Add(t.duration) }

// From is the expiry of an entry made at now.
func (t TTL) From(now time.Time) Expiry {
	if !t.IsLimited() {
		return Never
	}
	return ExpiresAt(t.EndsAt(now))
}

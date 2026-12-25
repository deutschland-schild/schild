// Package allow has the values of an entry of the allowlist: what it spares a client, and until
// when it counts.
package allow

import (
	"database/sql/driver"
	"fmt"
	"time"

	"github.com/deutschland-schild/schild/contract/msg"
)

// Expiry is when an entry of the allowlist ends, or that it never does. As text it is "never"
// or a time in UTC such as 2026-11-30T00:00:00Z.
//
// JSON and the database read every text, for one entry that cannot be read must not cost the
// others: ask Unreadable. The zero value says nothing and counts as never.
type Expiry struct {
	text string
	at   time.Time // zero for never, and when the text cannot be read
}

var Never = Expiry{text: "never"}

// ExpiresAt cuts off the part of a second.
func ExpiresAt(t time.Time) Expiry {
	text := msg.FormatTime(t)
	return Expiry{text: text, at: t.UTC().Truncate(time.Second)}
}

// ParseExpiry is for what somebody entered: never, or a time of RFC 3339 in any time zone.
func ParseExpiry(text string) (Expiry, error) {
	if text == Never.text {
		return Never, nil
	}
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return Expiry{}, fmt.Errorf("%q is not never or a time such as 2026-11-30T00:00:00Z", text)
	}
	return ExpiresAt(at), nil
}

func (e Expiry) String() string {
	if e.IsZero() {
		return Never.text
	}
	return e.text
}

// IsZero reports whether nothing was said.
func (e Expiry) IsZero() bool { return e.text == "" }

// Unreadable reports whether a stored text is neither never nor a time.
func (e Expiry) Unreadable() bool { return !e.IsZero() && e != Never && e.at.IsZero() }

// WellFormed reports whether the text is written as the contracts have it: never, or a time in
// UTC with whole seconds.
func (e Expiry) WellFormed() bool {
	return e == Never || !e.at.IsZero() && e.text == msg.FormatTime(e.at)
}

// Passed reports whether the entry has ended. One with an unreadable end stays.
func (e Expiry) Passed(now time.Time) bool { return !e.at.IsZero() && !now.Before(e.at) }

func (e Expiry) MarshalText() ([]byte, error) { return []byte(e.String()), nil }

func (e *Expiry) UnmarshalText(text []byte) error {
	*e = Expiry{text: string(text)}
	if at, err := time.Parse(time.RFC3339, e.text); err == nil {
		e.at = at.UTC()
	}
	return nil
}

func (e Expiry) Value() (driver.Value, error) { return e.String(), nil }

func (e *Expiry) Scan(column any) error {
	text, ok := column.(string)
	if !ok {
		return fmt.Errorf("an expiry is text, not %T", column)
	}
	return e.UnmarshalText([]byte(text))
}

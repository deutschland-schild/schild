package allow

import (
	"database/sql/driver"
	"errors"
	"fmt"
)

// Level is what an entry of the allowlist spares a client. The zero value is a client without
// an entry.
//
// JSON and the database read every text, for one entry that cannot be read must not cost the
// others: ask Known.
type Level struct{ name string }

var (
	NoBlock   = Level{"no_block"}   // checked and recorded, never blocked
	BypassWAF = Level{"bypass_waf"} // not checked at all
)

// ParseLevel is for what somebody entered.
func ParseLevel(name string) (Level, error) {
	if l := (Level{name}); l.Known() {
		return l, nil
	}
	return Level{}, errors.New("no_block or bypass_waf")
}

func (l Level) String() string { return l.name }

// IsZero reports whether there is no entry.
func (l Level) IsZero() bool { return l == Level{} }

func (l Level) Known() bool { return l == NoBlock || l == BypassWAF }

func (l Level) MarshalText() ([]byte, error) { return []byte(l.name), nil }

func (l *Level) UnmarshalText(text []byte) error {
	l.name = string(text)
	return nil
}

func (l Level) Value() (driver.Value, error) { return l.name, nil }

func (l *Level) Scan(column any) error {
	text, ok := column.(string)
	if !ok {
		return fmt.Errorf("a level is text, not %T", column)
	}
	l.name = text
	return nil
}

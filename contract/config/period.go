package config

import (
	"fmt"
	"strconv"
	"time"
)

// Period is the time a rate limit counts over (RateLimitDraft.per): 1s to 59s, 1m to 59m or
// 1h to 24h, so every length has one text. The zero value is no period.
type Period struct {
	length time.Duration
	// unreadable is a text that is no period, as someone wrote it.
	unreadable string
}

// PeriodOf is the period of a length. WellFormed says whether a limit may have it.
func PeriodOf(length time.Duration) Period { return Period{length: length} }

func ParsePeriod(text string) (Period, error) {
	var p Period
	_ = p.UnmarshalText([]byte(text))
	return p, p.Check()
}

// Check returns why a limit cannot have the period, nil when it can.
func (p Period) Check() error {
	if !p.WellFormed() {
		return fmt.Errorf("per %q is not 1s to 59s, 1m to 59m or 1h to 24h", p)
	}
	return nil
}

func (p Period) WellFormed() bool {
	switch l := p.length; {
	case l < time.Second || l > 24*time.Hour:
		return false
	case l < time.Minute:
		return l%time.Second == 0
	case l < time.Hour:
		return l%time.Minute == 0
	default:
		return l%time.Hour == 0
	}
}

func (p Period) Length() time.Duration { return p.length }

func (p Period) String() string {
	switch l := p.length; {
	case l == 0:
		return p.unreadable
	case l%time.Hour == 0:
		return strconv.Itoa(int(l/time.Hour)) + "h"
	case l%time.Minute == 0:
		return strconv.Itoa(int(l/time.Minute)) + "m"
	case l%time.Second == 0:
		return strconv.Itoa(int(l/time.Second)) + "s"
	default:
		return l.String()
	}
}

func (p Period) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText keeps a text that is no period: WellFormed is false then, and one such limit does
// not cost the others.
func (p *Period) UnmarshalText(text []byte) error {
	*p = Period{unreadable: string(text)}
	if length, err := time.ParseDuration(string(text)); err == nil {
		// Only the one text of a length counts: 60s and 1h0m are none.
		if read := PeriodOf(length); read.WellFormed() && read.String() == string(text) {
			*p = read
		}
	}
	return nil
}

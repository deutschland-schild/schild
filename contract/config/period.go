package config

import (
	"encoding/json"
	"fmt"
	"math"
	"time"
)

// Period is the time a rate limit counts over (RateLimitDraft.window_s): whole seconds, up to a
// day. In JSON it is their number. The zero value is no period.
type Period struct{ length time.Duration }

// PeriodOf is the period of a length. Check says whether a limit can have it.
func PeriodOf(length time.Duration) Period { return Period{length: length} }

// Check returns why a limit cannot have the period, nil when it can.
func (p Period) Check() error {
	if p.length < time.Second || p.length > 24*time.Hour || p.length%time.Second != 0 {
		return fmt.Errorf("the window %s is not a whole number of seconds from 1s to 24h", p)
	}
	return nil
}

func (p Period) Length() time.Duration { return p.length }

func (p Period) Seconds() int { return int(p.length / time.Second) }

func (p Period) String() string { return p.length.String() }

func (p Period) MarshalJSON() ([]byte, error) { return json.Marshal(p.Seconds()) }

func (p *Period) UnmarshalJSON(text []byte) error {
	var seconds int64
	if err := json.Unmarshal(text, &seconds); err != nil {
		return err
	}
	if seconds < 0 || seconds > math.MaxInt32 {
		return fmt.Errorf("%d seconds are no window", seconds)
	}
	*p = PeriodOf(time.Duration(seconds) * time.Second)
	return nil
}

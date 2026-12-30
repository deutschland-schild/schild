// Package duration_settings checks and prints the lengths of time in the settings, which are
// written as in Caddy: 10s, 1h30m or 30d.
package duration_settings

import (
	"fmt"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// Day is what Caddy takes a d for.
const Day = 24 * time.Hour

// Check refuses a length outside of least and most, and one that is not a whole number of unit.
// The unit is what the database and the APIs count in.
func Check(set caddy.Duration, unit, least, most time.Duration) error {
	d := time.Duration(set)
	if d < least || d > most {
		return fmt.Errorf("%s is not between %s and %s", Text(d), Text(least), Text(most))
	}
	if d%unit != 0 {
		return fmt.Errorf("%s is not a whole number of %s", Text(d), unitNames[unit])
	}
	return nil
}

var unitNames = map[time.Duration]string{
	time.Millisecond: "milliseconds", time.Second: "seconds", time.Minute: "minutes", time.Hour: "hours", Day: "days",
}

// In is the length as a number of unit. Check says whether it comes out even.
func In(set caddy.Duration, unit time.Duration) int { return int(time.Duration(set) / unit) }

// Text is the length as somebody writes it in a Caddyfile: 30d, not 720h0m0s.
func Text(d time.Duration) string {
	if d != 0 && d%Day == 0 {
		return fmt.Sprintf("%dd", d/Day)
	}
	text := d.String()
	if strings.HasSuffix(text, "m0s") {
		text = strings.TrimSuffix(text, "0s")
	}
	if strings.HasSuffix(text, "h0m") {
		text = strings.TrimSuffix(text, "0m")
	}
	return text
}

package impl

import (
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
)

// schedule says when a job is due at a given time.
type schedule struct{ jobs.Schedule }

// Bounds of a job. MinGrace is the shortest Schedule.Grace.
const (
	defaultGrace = 2 * time.Minute
	MinGrace     = 5 * time.Second
	maxGrace     = time.Hour
	// maxItems bounds the items a run may note as done.
	maxItems = 256
	// maxName bounds a task's name, so the ids derived from it fit the 64
	// characters of a job record.
	maxName = 40
)

// errSchedule is a schedule that cannot be read.
var errSchedule = errors.New("jobs: schedule not valid")

func (s schedule) off() bool { return s.Every <= 0 && !s.Daily }

func (s schedule) check() error {
	if s.off() {
		return nil
	}
	if s.Every > 0 && s.Daily {
		return errSchedule
	}
	if s.Daily {
		if s.Hour < 0 || s.Hour > 23 || s.Minute < 0 || s.Minute > 59 {
			return errSchedule
		}
		if s.Weekday != nil && (*s.Weekday < time.Sunday || *s.Weekday > time.Saturday) {
			return errSchedule
		}
		if _, err := s.location(); err != nil {
			return errSchedule
		}
	}
	return nil
}

func (s schedule) location() (*time.Location, error) {
	if s.Zone == "" {
		return time.UTC, nil
	}
	return time.LoadLocation(s.Zone)
}

func (s schedule) grace() time.Duration {
	g := s.Grace
	if g <= 0 {
		g = defaultGrace
	}
	return min(max(g, MinGrace), maxGrace)
}

// nominal is the usual distance between two periods.
func (s schedule) nominal() time.Duration {
	switch {
	case s.Every > 0:
		return s.Every
	case s.Weekday != nil:
		return 7 * 24 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// occurrence returns the instant at which hour:minute falls on the calendar
// day y-mo-d in loc. A time that does not exist on that day (the clock is
// put forward over it) falls on the next minute that exists; a time that
// exists twice (the clock is put back over it) falls on the first of the
// two.
func occurrence(y int, mo time.Month, d, hour, minute int, loc *time.Location) time.Time {
	t := time.Date(y, mo, d, hour, minute, 0, 0, loc)
	same := func(x time.Time) bool {
		x = x.In(loc)
		return x.Year() == y && x.Month() == mo && x.Day() == d && x.Hour() == hour && x.Minute() == minute
	}
	if same(t) {
		// Twice on this day: the earlier one is up to two hours before.
		for _, back := range []time.Duration{2 * time.Hour, time.Hour, 30 * time.Minute} {
			if e := t.Add(-back); same(e) {
				return e
			}
		}
		return t
	}
	// It does not exist: the first minute of that day at or after it.
	want := hour*60 + minute
	for x := t.Add(-3 * time.Hour).Truncate(time.Minute); x.Before(t.Add(3 * time.Hour)); x = x.Add(time.Minute) {
		l := x.In(loc)
		if l.Year() == y && l.Month() == mo && l.Day() == d && l.Hour()*60+l.Minute() >= want {
			return x
		}
	}
	return t
}

// latest returns the last occurrence of a Daily schedule at or before now;
// zero: none within the last eight days (never, for a valid schedule).
func (s schedule) latest(now time.Time) time.Time {
	loc, err := s.location()
	if err != nil {
		return time.Time{}
	}
	day := now.In(loc)
	for i := 0; i <= 8; i++ {
		c := day.AddDate(0, 0, -i)
		if s.Weekday != nil && c.Weekday() != *s.Weekday {
			continue
		}
		if t := occurrence(c.Year(), c.Month(), c.Day(), s.Hour, s.Minute, loc); !t.After(now) {
			return t.UTC()
		}
	}
	return time.Time{}
}

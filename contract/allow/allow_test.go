package allow

import (
	"encoding/json"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 500, time.UTC)

func TestExpiryReadsWhatIsStored(t *testing.T) {
	for text, want := range map[string]struct {
		written                        string
		unreadable, wellFormed, passed bool
	}{
		"never":                     {"never", false, true, false},
		"":                          {"never", false, false, false},
		"2026-11-30T12:00:00Z":      {"2026-11-30T12:00:00Z", false, true, true},
		"2026-11-30T12:00:01Z":      {"2026-11-30T12:00:01Z", false, true, false},
		"2026-11-30T12:00:00+02:00": {"2026-11-30T12:00:00+02:00", false, false, true},
		"7d":                        {"7d", true, false, false},
	} {
		var e, stored Expiry
		if err := e.UnmarshalText([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if e.String() != want.written || e.Unreadable() != want.unreadable || e.WellFormed() != want.wellFormed || e.Passed(now) != want.passed {
			t.Errorf("%q: written %q, unreadable %v, well-formed %v, passed %v", text, e, e.Unreadable(), e.WellFormed(), e.Passed(now))
		}
		if err := stored.Scan(text); err != nil || stored != e {
			t.Errorf("%q: from the database %+v, %v", text, stored, err)
		}
		if b, err := json.Marshal(e); err != nil || string(b) != `"`+want.written+`"` {
			t.Errorf("%q: as JSON %s, %v", text, b, err)
		}
	}
}

func TestParseExpiry(t *testing.T) {
	for text, want := range map[string]string{"never": "never", "2026-11-30T12:00:00Z": "2026-11-30T12:00:00Z", "2026-11-30T12:00:00+02:00": "2026-11-30T10:00:00Z"} {
		if e, err := ParseExpiry(text); err != nil || e.String() != want || !e.WellFormed() {
			t.Errorf("%q: %q, %v", text, e, err)
		}
	}
	for _, text := range []string{"", "7d", "2026-11-30"} {
		if e, err := ParseExpiry(text); err == nil {
			t.Errorf("%q was read as %q", text, e)
		}
	}
}

func TestTTL(t *testing.T) {
	for name, want := range map[string]string{"24h": "2026-12-01T12:00:00Z", "7d": "2026-12-07T12:00:00Z", "30d": "2026-12-30T12:00:00Z", "never": "never"} {
		ttl, err := ParseTTL(name)
		if err != nil || ttl.String() != name || ttl.From(now).String() != want {
			t.Errorf("%s: %v from now is %v, %v", name, ttl, ttl.From(now), err)
		}
	}
	for _, name := range []string{"", "1y", "7D"} {
		if ttl, err := ParseTTL(name); err == nil {
			t.Errorf("%q was read as %v", name, ttl)
		}
	}
}

func TestLevel(t *testing.T) {
	for name, known := range map[string]bool{"no_block": true, "bypass_waf": true, "": false, "all": false} {
		parsed, err := ParseLevel(name)
		if (err == nil) != known || known && parsed.String() != name {
			t.Errorf("%q was read as %q, %v", name, parsed, err)
		}
		var stored, sent Level
		if err := stored.Scan(name); err != nil || stored.String() != name || stored.Known() != known || stored.IsZero() != (name == "") {
			t.Errorf("%q: from the database %q, %v", name, stored, err)
		}
		if b, err := json.Marshal(stored); err != nil || json.Unmarshal(b, &sent) != nil || sent != stored {
			t.Errorf("%q: through JSON %q, %v", name, sent, err)
		}
	}
}

package duration_settings

import (
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", 90 * time.Second: "1m30s", time.Minute: "1m", 90 * time.Minute: "1h30m", 12 * time.Hour: "12h",
		36 * time.Hour: "36h", 30 * Day: "30d", 1500 * time.Millisecond: "1.5s", 10 * time.Minute: "10m", time.Hour + time.Second: "1h0m1s",
	} {
		if got := Text(d); got != want {
			t.Errorf("%d: %s, want %s", d, got, want)
		}
		if back, err := caddy.ParseDuration(want); err != nil || back != d {
			t.Errorf("Caddy reads %s as %s, %v", want, back, err)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{Day, ""},
		{90 * Day, ""},
		{12 * time.Hour, "12h is not between 1d and 90d"},
		{91 * Day, "91d is not between 1d and 90d"},
		{36 * time.Hour, "36h is not a whole number of days"},
	} {
		got := ""
		if err := Check(caddy.Duration(c.d), Day, Day, 90*Day); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.d, got, c.want)
		}
	}
}

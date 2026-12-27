package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// parse reads the settings as Caddy does: decode, defaults, check.
func parse(raw string) (*IntegrationAPIConfig, error) {
	c := new(IntegrationAPIConfig)
	if err := caddy.StrictUnmarshalJSON([]byte(raw), c); err != nil {
		return nil, err
	}
	c.SetDefaults()
	return c, c.Check()
}

func TestDefaults(t *testing.T) {
	c, err := parse(`{}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enabled || c.Listen != "127.0.0.1:8790" || c.RequestsPerMinutePerKey != 600 || c.MaxConcurrentPerKey != 8 || c.SessionsPerMinutePerKey != 600 ||
		c.WritesPerHourPerWebsite != 60 || c.WritesPerHour != 600 || c.MaxConcurrent != 32 {
		t.Errorf("%+v", c)
	}
}

// The API is for the backend of a portal: never in plain text over a network, and never on
// the internet.
func TestAddress(t *testing.T) {
	const tls = `, "tls": {"cert_file": "/etc/schild/portal.pem", "key_file": "/etc/schild/portal.key"}`
	for _, c := range []struct{ listen, tls, refused string }{
		{listen: "127.0.0.1:8790"},
		{listen: "[::1]:8790"},
		{listen: "10.0.0.5:8790", tls: tls},
		{listen: "100.64.0.5:8790", tls: tls},
		{listen: "[fd00::5]:8790", tls: tls},
		{listen: "169.254.0.5:8790", tls: tls},
		{listen: "10.0.0.5:8790", refused: "needs a certificate"},
		{listen: "100.64.0.5:8790", refused: "needs a certificate"},
		{listen: "0.0.0.0:8790", tls: tls, refused: "never for the internet"},
		{listen: "[::]:8790", tls: tls, refused: "never for the internet"},
		{listen: "203.0.113.5:8790", tls: tls, refused: "never for the internet"},
		{listen: "[2001:db8::1]:8790", tls: tls, refused: "never for the internet"},
		{listen: "127.0.0.1:0", refused: "integration_api.listen"},
		{listen: "127.0.0.1:99999", refused: "integration_api.listen"},
		{listen: "999.0.0.1:8790", refused: "integration_api.listen"},
	} {
		_, err := parse(fmt.Sprintf(`{"enabled": true, "listen": %q%s}`, c.listen, c.tls))
		if c.refused == "" && err != nil || c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("%s: %v, want %q", c.listen, err, c.refused)
		}
	}
}

// Each limit holds while the API is off too.
func TestLimits(t *testing.T) {
	hosts := func(n int) string {
		var list []string
		for i := range n {
			list = append(list, fmt.Sprintf(`"h%d.example"`, i))
		}
		return strings.Join(list, ",")
	}
	long := strings.Repeat(strings.Repeat("a", 49)+".", 5) // 250 characters
	for _, valid := range []string{
		`{"requests_per_minute_per_key": 6000, "max_concurrent_per_key": 64, "sessions_per_minute_per_key": 6000, "writes_per_hour_per_website": 3600, "writes_per_hour": 36000, "max_concurrent": 256}`,
		`{"requests_per_minute_per_key": 1, "max_concurrent_per_key": 1, "sessions_per_minute_per_key": 1, "writes_per_hour_per_website": 1, "writes_per_hour": 1, "max_concurrent": 1}`,
		`{"allowed_hosts": [` + hosts(8) + `]}`,
		`{"allowed_hosts": ["` + long + `com"]}`,
	} {
		if _, err := parse(valid); err != nil {
			t.Errorf("%s: %v", valid, err)
		}
	}
	for _, c := range []struct{ raw, key string }{
		{`{"requests_per_minute_per_key": 6001}`, "requests_per_minute_per_key"},
		{`{"requests_per_minute_per_key": -1}`, "requests_per_minute_per_key"},
		{`{"max_concurrent_per_key": 65}`, "max_concurrent_per_key"},
		{`{"sessions_per_minute_per_key": 6001}`, "sessions_per_minute_per_key"},
		{`{"writes_per_hour_per_website": 3601}`, "writes_per_hour_per_website"},
		{`{"writes_per_hour": 36001}`, "writes_per_hour"},
		{`{"max_concurrent": 257}`, "max_concurrent"},
		{`{"listen": ":8790"}`, "listen"},
		{`{"listen": "localhost:8790"}`, "listen"},
		{`{"allowed_hosts": [` + hosts(9) + `]}`, "allowed_hosts"},
		{`{"allowed_hosts": ["a.example", "a.example"]}`, "allowed_hosts"},
		{`{"allowed_hosts": [""]}`, "allowed_hosts"},
		{`{"allowed_hosts": ["Portal.example"]}`, "allowed_hosts"},
		{`{"allowed_hosts": ["portal.example:443"]}`, "allowed_hosts"},
		{`{"allowed_hosts": ["` + long + `info"]}`, "allowed_hosts"},
		{`{"tls": {"cert_file": "/etc/schild/portal.pem"}}`, "tls"},
		{`{"tls": {"cert_file": "portal.pem", "key_file": "/etc/schild/portal.key"}}`, "tls.cert_file"},
		{`{"tls": {"cert_file": "/etc/schild/portal.pem", "key_file": "/etc/schild/portal key"}}`, "tls.key_file"},
	} {
		if _, err := parse(c.raw); err == nil || !strings.Contains(err.Error(), "integration_api."+c.key+":") {
			t.Errorf("%s: %v, want an error that names %s", c.raw, err, c.key)
		}
	}
	if _, err := parse(`{"keys": []}`); err == nil {
		t.Error("an unknown key is not refused")
	}
}

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// parse reads the settings as Caddy does: decode, defaults, check.
func parse(raw string) (*DashboardConfig, error) {
	d := new(DashboardConfig)
	if err := caddy.StrictUnmarshalJSON([]byte(raw), d); err != nil {
		return nil, err
	}
	d.SetDefaults()
	return d, d.Check()
}

func TestDashboardDefaults(t *testing.T) {
	t.Parallel()
	d, err := parse(`{}`)
	if err != nil {
		t.Fatal(err)
	}
	if !*d.Enabled || d.Listen != "127.0.0.1:8788" || d.SessionTTLMinutes != 720 || len(d.AllowedHosts) != 0 || d.TLS.On() {
		t.Errorf("defaults %+v", d)
	}
	if d, err = parse(`{"enabled": false}`); err != nil || *d.Enabled {
		t.Errorf("switched off: %+v, %v", d, err)
	}
}

func TestDashboardValidSettings(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		`{"listen": "127.0.0.1:8788"}`,
		`{"listen": "[::1]:8788"}`,
		`{"listen": "localhost:8788"}`,
		`{"listen": "0.0.0.0:8788"}`,
		`{"listen": "[::]:8788"}`,
		`{"listen": ":8788"}`,
		`{"listen": "10.8.0.1:8788", "allowed_hosts": ["dash.vpn.example"], "tls": {"cert_file": "/etc/schild/dash.crt", "key_file": "/etc/schild/dash.key"}}`,
		`{"listen": "10.8.0.1:8788", "enabled": false}`,
		`{"allowed_hosts": []}`,
		`{"allowed_hosts": ["gateway.vpn.example", "schild-host"]}`,
		`{"session_ttl_minutes": 5}`,
		`{"session_ttl_minutes": 1440}`,
		`{"allowed_hosts": [` + hosts(32) + `]}`,
	} {
		if _, err := parse(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestDashboardRefusedSettings(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ raw, want string }{
		{`{"listen": "10.8.0.1:8788"}`, "is not on loopback and needs dashboard.tls"},
		{`{"listen": "dash.example:8788"}`, "is not on loopback and needs dashboard.tls"},
		{`{"listen": "127.0.0.1"}`, "dashboard.listen"},
		{`{"listen": "127.0.0.1:123456"}`, "dashboard.listen"},
		{`{"listen": "http://127.0.0.1:8788"}`, "dashboard.listen"},
		{`{"listen": "unix//run/dash.sock", "enabled": false}`, "dashboard.listen"},
		{`{"session_ttl_minutes": 4}`, "dashboard.session_ttl_minutes"},
		{`{"session_ttl_minutes": -1}`, "dashboard.session_ttl_minutes"},
		{`{"session_ttl_minutes": 1441}`, "dashboard.session_ttl_minutes"},
		{`{"allowed_hosts": ["gateway.vpn.example:8788"]}`, "dashboard.allowed_hosts"},
		{`{"allowed_hosts": ["https://gateway.vpn.example"]}`, "dashboard.allowed_hosts"},
		{`{"allowed_hosts": ["*.vpn.example"]}`, "dashboard.allowed_hosts"},
		{`{"allowed_hosts": [""]}`, "dashboard.allowed_hosts"},
		{`{"allowed_hosts": ["gateway.vpn.example", "gateway.vpn.example"]}`, "twice in the list"},
		{`{"allowed_hosts": ["` + strings.Repeat("a.", 126) + `ab"]}`, "dashboard.allowed_hosts"},
		{`{"allowed_hosts": [` + hosts(33) + `]}`, "more than 32"},
		{`{"allowed_hosts": "gateway.vpn.example"}`, "allowed_hosts"},
		{`{"tls": {"cert_file": "/etc/schild/dash.crt"}}`, "cert_file and key_file belong together"},
		{`{"tls": {"key_file": "/etc/schild/dash.key"}}`, "cert_file and key_file belong together"},
		{`{"enabled": false, "tls": {"key_file": "/etc/schild/dash.key"}}`, "cert_file and key_file belong together"},
		{`{"tls": {"cert_file": "dash.crt", "key_file": "/etc/schild/dash.key"}}`, "dashboard.tls.cert_file"},
		{`{"tls": {"cert_file": "/etc/schild/dash.crt", "key_file": "/etc/schild/a key"}}`, "dashboard.tls.key_file"},
		{`{"tls": {"cert_file": "/etc/schild/dash.crt", "key_file": "/etc/schild/dash.key", "ca_file": "/etc/schild/ca.crt"}}`, "ca_file"},
		{`{"no_such_key": 1}`, "no_such_key"},
	} {
		if _, err := parse(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.raw, err, c.want)
		}
	}
}

// hosts is a JSON list of n host names, without its brackets.
func hosts(n int) string {
	var names []string
	for i := range n {
		names = append(names, fmt.Sprintf("%q", fmt.Sprintf("h%d.example", i)))
	}
	return strings.Join(names, ", ")
}

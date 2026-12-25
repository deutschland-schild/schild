package main

import (
	"strings"
	"testing"
)

func TestMissingFlags(t *testing.T) {
	const std = "--config /etc/schild/Caddyfile --adapter schild"
	for _, c := range []struct{ env, in, want string }{
		{"", "reload", std},
		{"", "run", std},
		{"/srv/Caddyfile", "run", "--config /srv/Caddyfile --adapter schild"},
		{"/srv/site.conf", "validate", "--config /srv/site.conf --adapter schild"},
		{"/srv/Caddyfile", "reload --force", "--config /srv/Caddyfile --adapter schild"},
		{"", "run --watch --pidfile x.pid -c site.conf", "--adapter schild"},
		{"/srv/Caddyfile", "run --config /x/other", "--adapter schild"},
		{"", "run -c site.conf", "--adapter schild"},
		{"", "run --config=a.JSON", ""},
		{"", "reload --adapter schild", "--config /etc/schild/Caddyfile"},
		{"", "run --config other --adapter other", ""},
		{"/srv/Caddyfile", "run --config Caddyfile", "--adapter schild"},
		{"", "run -cx.json", ""},
		{"", "adapt --adapter caddyfile", ""},
		{"/srv/Caddyfile", "fmt Caddyfile", ""},
		{"", "stop", std},
	} {
		getenv := func(k string) string {
			if k == "SCHILD_CONFIG" {
				return c.env
			}
			return ""
		}
		if got := strings.Join(missingFlags(strings.Fields(c.in), getenv), " "); got != c.want {
			t.Errorf("SCHILD_CONFIG=%q %s:\n got %s\nwant %s", c.env, c.in, got, c.want)
		}
	}
}

func TestOldRunFlag(t *testing.T) {
	for in, refused := range map[string]bool{
		"run": false, "run --config other": false, "run -c other": false, "run --watch": false, "reload -config a": false,
		"run -config other": true, "run -config=other": true, "run -data /x": true, "run -check": true,
	} {
		if err := oldRunFlag(strings.Fields(in)); (err != nil) != refused {
			t.Errorf("%s: %v, want refused %v", in, err, refused)
		}
	}
}

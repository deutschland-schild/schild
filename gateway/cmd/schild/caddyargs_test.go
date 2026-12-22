package main

import (
	"strings"
	"testing"
)

func TestMissingFlags(t *testing.T) {
	const std = "--config /etc/schild/schild.yaml --adapter schild"
	for _, c := range []struct{ env, in, want string }{
		{"", "reload", std},
		{"", "run", std},
		{"/srv/s.yaml", "run", "--config /srv/s.yaml --adapter schild"},
		{"/srv/site.conf", "validate", "--config /srv/site.conf --adapter schild"},
		{"/srv/s.yaml", "reload --force", "--config /srv/s.yaml --adapter schild"},
		{"", "run --watch --pidfile x.pid -c a.yml", "--adapter schild"},
		{"/srv/s.yaml", "run --config /x/a.yaml", "--adapter schild"},
		{"", "run -c a.yml", "--adapter schild"},
		{"", "run --config=a.YAML", "--adapter schild"},
		{"", "reload --adapter schild", "--config /etc/schild/schild.yaml"},
		{"", "run --config a.yaml --adapter other", ""},
		{"/srv/s.yaml", "run --config Caddyfile", ""},
		{"", "run -cx.json", ""},
		{"", "adapt --adapter caddyfile", ""},
		{"/srv/s.yaml", "fmt Caddyfile", ""},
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
		"run": false, "run --config a.yaml": false, "run -c a.yaml": false, "run --watch": false, "reload -config a": false,
		"run -config a.yaml": true, "run -config=a.yaml": true, "run -data /x": true, "run -check": true,
	} {
		if err := oldRunFlag(strings.Fields(in)); (err != nil) != refused {
			t.Errorf("%s: %v, want refused %v", in, err, refused)
		}
	}
}

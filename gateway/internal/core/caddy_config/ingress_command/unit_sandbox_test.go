package ingress_command

import (
	"strings"
	"testing"
)

func TestParseUnitSandbox(t *testing.T) {
	// The shipped unit, as systemd 252 prints it.
	u := parseUnitSandbox("ReadWritePaths=-/var/log/caddy +/srv/logs/\nProtectSystem=strict\nStateDirectory=schild\nLogsDirectory=\nLoadState=loaded\n")
	if !u.Known || u.Absent || !u.Strict || strings.Join(u.Paths, " ") != "/var/log/caddy /srv/logs /var/lib/schild" || strings.Join(u.State, " ") != "/var/lib/schild" {
		t.Errorf("shipped unit: %+v", u)
	}
	if u := parseUnitSandbox("LoadState=not-found\nProtectSystem=no\nReadWritePaths=\n"); u.Known || !u.Absent {
		t.Errorf("no unit: %+v", u)
	}
	if u := parseUnitSandbox("LoadState=loaded\nProtectSystem=full\nReadWritePaths=\n"); !u.Known || u.Strict {
		t.Errorf("unit without strict: %+v", u)
	}
	if u := parseUnitSandbox(""); u.Known || u.Absent {
		t.Errorf("no answer: %+v", u)
	}
	for path, want := range map[string]bool{"/var/log/caddy/a.log": true, "/var/log/caddy": true, "/var/log/caddy2/a.log": false, "/var/log/a.log": false} {
		if below(path, "/var/log/caddy") != want {
			t.Errorf("below(%s) != %v", path, want)
		}
	}
}

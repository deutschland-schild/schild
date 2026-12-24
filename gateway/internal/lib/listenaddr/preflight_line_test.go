package listenaddr

import (
	"strings"
	"testing"
)

func TestPreflightLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ addr, exposed, want string }{
		{"127.0.0.1:9101", "ok        fine", "ok        metrics on 127.0.0.1:9101 (loopback"},
		{"0.0.0.0:9101", "", "WARN      metrics on 0.0.0.0:9101 is not loopback"},
		{"0.0.0.0:9101", "ok        fine", "ok        fine"},
		{"9101", "ok        fine", `WARN      metrics listen address "9101" is not host:port`},
	} {
		if got := PreflightLine("metrics", c.addr, c.exposed); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", c.addr, got, c.want)
		}
	}
}

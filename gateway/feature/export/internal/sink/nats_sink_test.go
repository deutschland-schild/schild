package sink

import (
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/nats-io/nats.go"

	"github.com/deutschland-schild/schild/gateway/feature/export/config"
)

func TestShortEventType(t *testing.T) {
	cases := map[string]string{
		"schild.request.blocked.v1":     "request.blocked",
		"schild.behaviour.triggered.v1": "behaviour.triggered",
		"schild.ratelimit.exceeded.v1":  "ratelimit.exceeded",
		"custom.event":                  "custom.event",
		"":                              "unknown",
	}
	for in, want := range cases {
		if got := shortEventType(in); got != want {
			t.Errorf("ShortEventType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNATSSinkStartsWhenBrokerDown(t *testing.T) {
	// An unreachable NATS broker must never prevent Schild from starting.
	cfg := config.NATSConfig{
		Enabled:       true,
		URLs:          []string{"nats://127.0.0.1:1"},
		SubjectPrefix: "schild",
		Timeout:       caddy.Duration(500 * time.Millisecond),
	}
	s, err := NewNATSSink(cfg, "gw-1", nil)
	if err != nil {
		t.Fatalf("NewNATSSink should not fail startup when broker is down: %v", err)
	}
	_ = s.Close()
}

// TestNATSKeepsNothingWhileDisconnected: a record that counts as dropped does not arrive later.
func TestNATSKeepsNothingWhileDisconnected(t *testing.T) {
	s, err := NewNATSSink(config.NATSConfig{URLs: []string{"nats://127.0.0.1:1"}}, "gw-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	var options nats.Options
	for _, set := range s.connectOptions {
		if err := set(&options); err != nil {
			t.Fatal(err)
		}
	}
	if options.ReconnectBufSize != -1 {
		t.Errorf("buffer of %d bytes, want none (-1)", options.ReconnectBufSize)
	}
}

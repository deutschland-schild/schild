package sink

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/export/config"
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
		TimeoutMS:     500,
	}
	s, err := NewNATSSink(cfg, "gw-1", nil)
	if err != nil {
		t.Fatalf("NewNATSSink should not fail startup when broker is down: %v", err)
	}
	_ = s.Close()
}

package config

import (
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// parse reads the settings as Caddy does: decode, defaults, check.
func parse(raw string) (*AgentAPIConfig, error) {
	c := new(AgentAPIConfig)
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
	if !c.On() || c.Listen != "127.0.0.1:8789" || c.RequestsPerMinute != 120 || c.MaxConcurrent != 2 || c.LogDays != 30 ||
		c.BlockWritesPerHour != 600 || c.MaxAgentBlocks != 2000 {
		t.Errorf("%+v", c)
	}
	if c, err = parse(`{"enabled": false}`); err != nil || c.On() {
		t.Errorf("switched off: %+v %v", c, err)
	}
	if new(AgentAPIConfig).On() {
		t.Error("on without SetDefaults")
	}
}

func TestLimits(t *testing.T) {
	for _, valid := range []string{
		`{"enabled": true, "listen": "127.0.0.1:9790", "requests_per_minute": 30, "max_concurrent": 1, "log_days": 90}`,
		`{"requests_per_minute": 600, "max_concurrent": 8, "log_days": 90, "block_writes_per_hour": 36000, "max_agent_blocks": 4096}`,
		`{"requests_per_minute": 1, "max_concurrent": 1, "log_days": 1, "block_writes_per_hour": 1, "max_agent_blocks": 1}`,
		`{"listen": "[::1]:8789"}`,
		`{"enabled": false, "listen": "localhost:8789"}`,
		`{"listen": "0.0.0.0:8789"}`, // a container that publishes the port on 127.0.0.1 of its host
		`{"listen": "[::]:8789"}`,
	} {
		if _, err := parse(valid); err != nil {
			t.Errorf("%s: %v", valid, err)
		}
	}
	for _, c := range []struct{ raw, key string }{
		{`{"listen": "203.0.113.5:8789"}`, "listen"},
		{`{"listen": "10.0.0.1:8789"}`, "listen"}, // not even a private network
		{`{"listen": "[2001:db8::1]:8789"}`, "listen"},
		{`{"listen": ":8789"}`, "listen"},
		{`{"enabled": false, "listen": "203.0.113.5:8789"}`, "listen"},
		{`{"requests_per_minute": -1}`, "requests_per_minute"},
		{`{"requests_per_minute": 601}`, "requests_per_minute"},
		{`{"max_concurrent": 9}`, "max_concurrent"},
		{`{"log_days": 91}`, "log_days"},
		{`{"block_writes_per_hour": -1}`, "block_writes_per_hour"},
		{`{"block_writes_per_hour": 36001}`, "block_writes_per_hour"},
		{`{"max_agent_blocks": 4097}`, "max_agent_blocks"},
	} {
		if _, err := parse(c.raw); err == nil || !strings.Contains(err.Error(), "agentapi."+c.key+":") {
			t.Errorf("%s: %v, want an error that names %s", c.raw, err, c.key)
		}
	}
	// Tokens never lie in a config.
	for _, refused := range []string{`{"tokens": ["sat1_AAAA"]}`, `{"enabled": "true"}`} {
		if _, err := parse(refused); err == nil {
			t.Errorf("%s was not refused", refused)
		}
	}
}

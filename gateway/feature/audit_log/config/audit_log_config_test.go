package config

import (
	"encoding/json"
	"testing"
)

func TestAuditLogConfig(t *testing.T) {
	for text, want := range map[string]struct {
		days  int64
		valid bool
	}{
		`{}`:                     {365, true},
		`{"keep": "14d"}`:        {14, true},
		`{"keep": "36500d"}`:     {36500, true},
		`{"keep": "unlimited"}`:  {0, true},
		`{"output": ["stdout"]}`: {365, true},
		`{"output": ["file", "/var/log/audit.jsonl"]}`: {365, true},
		`{"keep": "0d"}`:                                 {},
		`{"keep": "36501d"}`:                             {},
		`{"keep": "36h"}`:                                {},
		`{"keep": "14"}`:                                 {},
		`{"keep": "forever"}`:                            {},
		`{"output": ["file", "audit.jsonl"]}`:            {},
		`{"output": ["file"]}`:                           {},
		`{"output": ["/var/log/audit.jsonl"]}`:           {},
		`{"output": ["stdout", "/var/log/audit.jsonl"]}`: {},
	} {
		var c AuditLogConfig
		if err := json.Unmarshal([]byte(text), &c); err != nil {
			t.Fatal(err)
		}
		if err := c.Check(); (err == nil) != want.valid {
			t.Errorf("%s: %v", text, err)
		} else if err == nil && c.Days() != want.days {
			t.Errorf("%s: %d days, want %d", text, c.Days(), want.days)
		}
	}
}

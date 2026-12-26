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
		`{}`:                                 {365, true},
		`{"keep_days": 14}`:                  {14, true},
		`{"keep_days": 36500}`:               {36500, true},
		`{"keep_days": "unlimited"}`:         {0, true},
		`{"stream": "stdout"}`:               {365, true},
		`{"stream": "/var/log/audit.jsonl"}`: {365, true},
		`{"keep_days": 0}`:                   {},
		`{"keep_days": 36501}`:               {},
		`{"keep_days": 1.5}`:                 {},
		`{"keep_days": "14"}`:                {},
		`{"keep_days": true}`:                {},
		`{"stream": "audit.jsonl"}`:          {},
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
